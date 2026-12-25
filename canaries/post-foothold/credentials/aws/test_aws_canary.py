import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace


HERE = Path(__file__).parent


def load_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class GeneratorTests(unittest.TestCase):
    def test_generated_pair_is_synthetic_and_planted(self):
        with tempfile.TemporaryDirectory() as temp:
            temp_path = Path(temp)
            output = temp_path / "output"
            credentials = temp_path / "home" / ".aws" / "credentials"
            config = temp_path / "home" / ".aws" / "config"
            env = temp_path / "application" / ".env"
            subprocess.run(
                [
                    "python3",
                    str(HERE / "generate-aws-canary.py"),
                    "--output-dir",
                    str(output),
                    "--location",
                    str(credentials),
                    "--location",
                    str(config),
                    "--location",
                    str(env),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            pair = __import__("json").loads((output / "credentials.json").read_text())
            self.assertTrue(pair["aws_access_key_id"].startswith("AKIA"))
            self.assertEqual(len(pair["aws_access_key_id"]), 20)
            self.assertEqual(len(pair["aws_secret_access_key"]), 40)
            self.assertIn(pair["aws_access_key_id"], credentials.read_text())
            self.assertIn("region = us-east-1", config.read_text())
            self.assertIn("AWS_ACCESS_KEY_ID=", env.read_text())
            self.assertEqual((credentials.stat().st_mode & 0o777), 0o600)


class MockTests(unittest.TestCase):
    def test_operation_parsing_from_query_and_target(self):
        mock = load_module("aws_canary_mock", "aws-canary-mock.py")
        handler = SimpleNamespace(headers={}, path="/")
        query = {"Action": ["GetCallerIdentity"]}
        self.assertEqual(mock.operation_from_request(handler, b"", query), ("aws", "GetCallerIdentity"))


if __name__ == "__main__":
    unittest.main()
