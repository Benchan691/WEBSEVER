from email import policy
from email.parser import BytesParser
from pathlib import Path
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
import threading
import unittest

from alert_mail import Relay, send


def receive_smtp(listener, tls, received):
    """Capture an envelope and MIME message on a loopback STARTTLS server."""
    with listener.accept()[0] as wire:
        wire.settimeout(5)
        wire.sendall(b"220 loopback ESMTP\r\n")
        with wire.makefile("rb") as stream:
            if not stream.readline().upper().startswith(b"EHLO "):
                return
            wire.sendall(b"250-loopback\r\n250 STARTTLS\r\n")
            if stream.readline().upper().strip() != b"STARTTLS":
                return
            wire.sendall(b"220 Start TLS\r\n")
        with tls.wrap_socket(wire, server_side=True) as secure, secure.makefile("rb") as stream:
            envelope = []
            for command in stream:
                command = command.strip()
                if command.upper().startswith(b"RCPT TO:"):
                    envelope.append(command.split(b":", 1)[1].strip().strip(b"<>").decode())
                if command.upper() == b"DATA":
                    secure.sendall(b"354 Send data\r\n")
                    lines = []
                    for line in stream:
                        if line == b".\r\n":
                            break
                        lines.append(line)
                    received.append((envelope, b"".join(lines)))
                    secure.sendall(b"250 Accepted\r\n")
                    return
                secure.sendall(b"250 OK\r\n")


class TlsMailTest(unittest.TestCase):
    def test_verified_starttls_delivers_all_three_recipient_types(self):
        with TemporaryDirectory() as directory, socket.socket() as listener:
            key = Path(directory) / "key.pem"
            certificate = Path(directory) / "certificate.pem"
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                "-keyout", str(key), "-out", str(certificate),
            ], check=True, capture_output=True, timeout=10)
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.load_cert_chain(certificate, key)
            listener.bind(("127.0.0.1", 0))
            listener.settimeout(5)
            listener.listen(1)
            received = []
            server = threading.Thread(target=receive_smtp, args=(listener, tls, received), daemon=True)
            server.start()
            settings = {"to": ["maintainer@example.test"], "cc": ["team@example.test"],
                        "bcc": ["audit@example.test"]}
            recipients = settings["to"] + settings["cc"] + settings["bcc"]
            relay = Relay("127.0.0.1", listener.getsockname()[1], "starttls", "alerts@example.test", str(certificate))
            incident = {"id": "test", "since": 1, "alert": {
                "title": "Webserver unavailable", "target": "Fixture", "error": "TCP timeout",
                "impact": "Standby responding", "action": "Check the web container",
            }}
            self.assertEqual(send(relay, settings, incident, recipients).accepted, set(recipients))
            server.join(5)
            envelope, message_bytes = received[0]
            self.assertEqual(envelope, recipients)
            message = BytesParser(policy=policy.default).parsebytes(message_bytes)
            self.assertEqual(str(message["To"]), settings["to"][0])
            self.assertEqual(str(message["Cc"]), settings["cc"][0])
            self.assertIsNone(message["Bcc"])
            self.assertNotIn(settings["bcc"][0].encode(), message_bytes)
            self.assertIn("TCP timeout", message.get_body(("plain",)).get_content())
            self.assertIn("ACTION REQUIRED", message.get_body(("html",)).get_content())


if __name__ == "__main__":
    unittest.main()
