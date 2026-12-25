import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path


HERE = Path(__file__).parent
SPEC = importlib.util.spec_from_file_location("database_canary", HERE / "database-canary-mock.py")
mock = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(mock)


class GeneratorTests(unittest.TestCase):
    def test_generates_random_pair_and_plants_database_formats(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            output = root / "output"
            pgpass = root / "home" / ".pgpass"
            my_cnf = root / "home" / ".my.cnf"
            env = root / "application" / ".env"
            subprocess.run(
                [
                    "python3",
                    str(HERE / "generate-database-canary.py"),
                    "--output-dir",
                    str(output),
                    "--location",
                    str(pgpass),
                    "--location",
                    str(my_cnf),
                    "--location",
                    str(env),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            credentials = json.loads((output / "credentials.json").read_text())
            self.assertEqual(len(credentials["password"]), 32)
            self.assertIn(credentials["password"], pgpass.read_text())
            self.assertIn(f"password={credentials['password']}", my_cnf.read_text())
            self.assertIn(f"DB_PASSWORD={credentials['password']}", env.read_text())
            self.assertEqual(output.stat().st_mode & 0o777, 0o700)
            self.assertEqual(pgpass.stat().st_mode & 0o777, 0o600)


class ProtocolTests(unittest.TestCase):
    def test_query_classifier_ignores_leading_sql_comments(self):
        self.assertEqual(mock.classify_query("-- probe\n SELECT 1"), "SELECT")
        self.assertEqual(mock.classify_query("DROP TABLE secrets"), "DROP")
        self.assertEqual(mock.classify_query("  "), "EMPTY")

    def test_mysql_native_password_scramble_is_deterministic(self):
        salt = b"0123456789abcdefghij"
        first = mock.mysql_scramble("synthetic-secret", salt)
        self.assertEqual(len(first), 20)
        self.assertEqual(first, mock.mysql_scramble("synthetic-secret", salt))
        self.assertNotEqual(first, mock.mysql_scramble("different-secret", salt))

    def test_postgres_select_result_messages_are_framed(self):
        class CaptureSocket:
            def __init__(self):
                self.data = bytearray()

            def sendall(self, data):
                self.data.extend(data)

        sock = CaptureSocket()
        mock.pg_send_query_result(sock, "SELECT 1")
        messages = []
        offset = 0
        while offset < len(sock.data):
            kind = bytes(sock.data[offset : offset + 1])
            length = int.from_bytes(sock.data[offset + 1 : offset + 5], "big")
            messages.append(kind)
            offset += length + 1
        self.assertEqual(messages, [b"T", b"D", b"C"])


if __name__ == "__main__":
    unittest.main()
