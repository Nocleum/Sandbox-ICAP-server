from __future__ import annotations

import socket

from .helpers import (
    decode_chunks,
    encode_chunks,
    encrypt_container,
    make_request,
    parse_icap_response,
    transact,
)


def _parse_http(
    payload: bytes,
    headers: dict[bytes, bytes],
) -> tuple[bytes, bytes]:
    """Выделить HTTP-заголовки и восстановить тело из ICAP-чанков."""
    assert b"res-hdr=0, res-body=" in headers[b"encapsulated"]
    offset = int(headers[b"encapsulated"].split(b"res-body=", 1)[1])
    http_headers = payload[:offset]
    body = decode_chunks(payload[offset:])
    return http_headers, body


def test_unencrypted_body_is_returned_unchanged(running_server) -> None:
    """Проверить, что обычное бинарное тело возвращается без изменений."""
    body = b"\x00\xff\x80plain\r\ndata"
    request = make_request(body, chunk_sizes=[1, 2, 3, 1, 4])
    response = transact(running_server, request)

    status, headers, payload, _ = parse_icap_response(response)
    assert status == b"ICAP/1.0 200 OK"
    assert b"istag" in headers
    assert headers[b"istag"] == b'"sandboxqav1"'

    http_headers, actual_body = _parse_http(payload, headers)
    assert actual_body == body
    expected_length = b"Content-Length: " + str(len(body)).encode()
    assert expected_length + b"\r\n" in http_headers
    assert b"X-Keep: exact-value\r\n" in http_headers
    assert http_headers.startswith(b"HTTP/1.1 200 OK\r\n")


def test_decrypts_container_split_across_arbitrary_chunks(
    running_server,
) -> None:
    """Проверить расшифровку ENC1, разделённого между разными чанками."""
    plaintext = b"\x00binary\xffpayload\r\nwith arbitrary bytes"
    encrypted_body = encrypt_container(plaintext)
    # Границы частей пересекают маркер ENC1, nonce, ciphertext и tag.
    sizes = [1, 1, 1, 1, 2, 3, 4, 1, 7, 2, 5, 1, 3, 1, 2]
    request = make_request(encrypted_body, chunk_sizes=sizes)
    response = transact(running_server, request)

    status, headers, payload, _ = parse_icap_response(response)
    assert status == b"ICAP/1.0 200 OK"

    http_headers, actual_body = _parse_http(payload, headers)
    assert actual_body == plaintext
    expected_length = b"Content-Length: " + str(len(plaintext)).encode()
    assert expected_length + b"\r\n" in http_headers
    assert b"Content-Type: application/octet-stream\r\n" in http_headers
    assert b"X-Keep: exact-value\r\n" in http_headers


def test_empty_plaintext_is_valid(running_server) -> None:
    """Проверить успешную обработку контейнера с пустым plaintext."""
    encrypted_body = encrypt_container(b"")
    chunk_sizes = [4, 12, 1, 1, 1, 1, 12]
    request = make_request(encrypted_body, chunk_sizes=chunk_sizes)
    response = transact(running_server, request)

    status, headers, payload, _ = parse_icap_response(response)
    assert status == b"ICAP/1.0 200 OK"

    http_headers, actual_body = _parse_http(payload, headers)
    assert actual_body == b""
    assert b"Content-Length: 0\r\n" in http_headers


def test_short_enc1_container_returns_4xx_with_istag(running_server) -> None:
    """Проверить ответ 4xx и наличие ISTag для короткого ENC1-контейнера."""
    response = transact(running_server, make_request(b"ENC1too-short"))
    status, headers, payload, _ = parse_icap_response(response)

    assert status.startswith(b"ICAP/1.0 4")
    assert b"istag" in headers
    assert headers[b"encapsulated"] == b"null-body=0"
    assert payload == b""


def test_authentication_failure_returns_4xx(running_server) -> None:
    """Проверить ответ 4xx при ошибке проверки тега аутентификации."""
    encrypted_body = bytearray(encrypt_container(b"secret"))
    encrypted_body[-1] ^= 0x80
    response = transact(running_server, make_request(bytes(encrypted_body)))

    status, headers, _, _ = parse_icap_response(response)
    assert status.startswith(b"ICAP/1.0 4")
    assert b"istag" in headers


def test_content_length_mismatch_returns_4xx(running_server) -> None:
    """Проверить отклонение HTTP-тела с неверным Content-Length."""
    body = b"abc"
    headers = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/octet-stream\r\n"
        b"Content-Length: 9\r\n\r\n"
    )
    request = make_request(body, http_headers=headers)
    response = transact(running_server, request)

    status, _, _, _ = parse_icap_response(response)
    assert status.startswith(b"ICAP/1.0 4")


def test_large_response_is_chunked_and_binary_safe(running_server) -> None:
    """Проверить передачу большого тела с любыми значениями байтов."""
    body = bytes(range(256)) * 100
    response = transact(
        running_server,
        make_request(body, chunk_sizes=[len(body)]),
    )

    status, headers, payload, _ = parse_icap_response(response)
    assert status == b"ICAP/1.0 200 OK"
    _, actual_body = _parse_http(payload, headers)
    assert actual_body == body


def test_request_can_arrive_in_small_tcp_writes(running_server) -> None:
    """Проверить разбор запроса, поступающего небольшими TCP-фрагментами."""
    body = encrypt_container(b"fragmented TCP write")
    request = make_request(body, chunk_sizes=[1] * len(body))
    fragments = [request[i:i + 3] for i in range(0, len(request), 3)]
    response = transact(running_server, request, fragments=fragments)

    status, headers, payload, _ = parse_icap_response(response)
    assert status == b"ICAP/1.0 200 OK"
    _, actual_body = _parse_http(payload, headers)
    assert actual_body == b"fragmented TCP write"


def test_server_continues_after_bad_container(running_server) -> None:
    """Проверить работу сервера после обработки некорректного контейнера."""
    bad_response = transact(running_server, make_request(b"ENC1bad"))
    assert parse_icap_response(bad_response)[0].startswith(b"ICAP/1.0 4")

    good_body = b"server still works"
    good_request = make_request(encrypt_container(good_body))
    good_response = transact(running_server, good_request)
    status, headers, payload, _ = parse_icap_response(good_response)
    assert status == b"ICAP/1.0 200 OK"
    _, actual_body = _parse_http(payload, headers)
    assert actual_body == good_body


def test_wrong_service_path_returns_404(running_server) -> None:
    """Проверить ответ 404 для URI неизвестного ICAP-сервиса."""
    request = make_request(b"abc", uri="icap://127.0.0.1/other")
    response = transact(running_server, request)
    status, headers, _, _ = parse_icap_response(response)

    assert status == b"ICAP/1.0 404 Not Found"
    assert b"istag" in headers


def test_non_respmod_method_returns_405(running_server) -> None:
    """Проверить запрет ICAP-метода, отличного от RESPMOD."""
    request = make_request(b"abc", method="REQMOD")
    response = transact(running_server, request)
    status, _, _, _ = parse_icap_response(response)

    assert status == b"ICAP/1.0 405 Method Not Allowed"


def test_malformed_icap_chunk_size_returns_4xx(running_server) -> None:
    """Проверить ответ 4xx при некорректном HEX-размере ICAP-чанка."""
    request = make_request(b"abc")
    malformed_request = request.replace(
        b"3\r\nabc\r\n",
        b"G\r\nabc\r\n",
        1,
    )
    response = transact(running_server, malformed_request)
    status, headers, payload, _ = parse_icap_response(response)

    assert status.startswith(b"ICAP/1.0 4")
    assert b"istag" in headers
    assert payload == b""


def test_preview_requests_continue_and_decrypt_in_same_connection(
    running_server,
) -> None:
    """Проверить обмен 100 Continue и расшифровку полного тела через TCP."""
    plaintext = b"Preview must not split the ENC1 crypto envelope."
    encrypted_body = encrypt_container(plaintext)
    preview_length = 20
    preview_body = encrypted_body[:preview_length]
    remaining_body = encrypted_body[preview_length:]
    http_headers = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/octet-stream\r\n"
        b"X-Keep: exact-value\r\n"
        + b"Content-Length: "
        + str(len(encrypted_body)).encode()
        + b"\r\n\r\n"
    )
    request_head = (
        b"RESPMOD icap://127.0.0.1:1344/decrypt ICAP/1.0\r\n"
        b"Host: 127.0.0.1\r\n"
        b"Connection: close\r\n"
        b"Preview: "
        + str(preview_length).encode()
        + b"\r\nEncapsulated: res-hdr=0, res-body="
        + str(len(http_headers)).encode()
        + b"\r\n\r\n"
    )

    with socket.create_connection(running_server, timeout=3.0) as client:
        client.settimeout(3.0)
        client.sendall(
            request_head
            + http_headers
            + encode_chunks(preview_body, [3, 5, 8, 4])
        )

        interim_response = bytearray()
        while b"\r\n\r\n" not in interim_response:
            part = client.recv(4096)
            assert part, "server closed before sending 100 Continue"
            interim_response.extend(part)

        assert bytes(interim_response) == b"ICAP/1.0 100 Continue\r\n\r\n"

        client.sendall(encode_chunks(remaining_body, [1, 2, 7, 3]))
        final_response = bytearray()
        while True:
            part = client.recv(65536)
            if not part:
                break
            final_response.extend(part)

    status, headers, payload, _ = parse_icap_response(bytes(final_response))
    assert status == b"ICAP/1.0 200 OK"
    http_header_block, actual_body = _parse_http(payload, headers)
    assert actual_body == plaintext
    assert b"HTTP/1.1 200 OK\r\n" in http_header_block
    assert b"Content-Type: application/octet-stream\r\n" in http_header_block
    assert b"X-Keep: exact-value\r\n" in http_header_block
    assert b"Content-Length: " + str(len(plaintext)).encode() + b"\r\n" in (
        http_header_block
    )


def test_preview_ieof_processes_complete_body_without_continue(
    running_server,
) -> None:
    """Проверить обработку полного Preview с ieof без 100 Continue."""
    plaintext = b"complete preview body"
    encrypted_body = encrypt_container(plaintext)
    http_headers = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/octet-stream\r\n"
        b"X-Keep: exact-value\r\n"
        + b"Content-Length: "
        + str(len(encrypted_body)).encode()
        + b"\r\n\r\n"
    )
    request = (
        b"RESPMOD icap://127.0.0.1:1344/decrypt ICAP/1.0\r\n"
        b"Host: 127.0.0.1\r\n"
        b"Connection: close\r\n"
        b"Preview: "
        + str(len(encrypted_body)).encode()
        + b"\r\nEncapsulated: res-hdr=0, res-body="
        + str(len(http_headers)).encode()
        + b"\r\n\r\n"
        + http_headers
        + encode_chunks(encrypted_body).removesuffix(b"0\r\n\r\n")
        + b"0; ieof\r\n\r\n"
    )
    response = transact(running_server, request)

    status, headers, payload, _ = parse_icap_response(response)
    assert status == b"ICAP/1.0 200 OK"
    _, actual_body = _parse_http(payload, headers)
    assert actual_body == plaintext
