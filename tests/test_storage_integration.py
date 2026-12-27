import subprocess, tempfile, unittest
from unittest.mock import patch
from zhivaya_set.storage import KopiaBackend, KopiaConfig, StorageError, _redact, probe_http_endpoint, seaweedfs_probes

class KopiaTests(unittest.TestCase):
    def setUp(self):
        self.which=patch("zhivaya_set.storage.shutil.which",return_value="/usr/bin/kopia")
        self.which.start(); self.addCleanup(self.which.stop)
        self.calls=[]
        def runner(command, **kwargs):
            self.calls.append((command, kwargs))
            return subprocess.CompletedProcess(command, 0, "OK\n", "")
        self.backend=KopiaBackend(KopiaConfig(timeout_seconds=20), runner=runner, environ={"KOPIA_PASSWORD":"secret"})
    def test_inventory_uses_no_shell(self):
        self.backend.snapshot_list()
        command, kwargs=self.calls[-1]
        self.assertEqual(command[-3:], ("snapshot","list","--all"))
        self.assertNotIn("shell", kwargs)
    def test_snapshot_requires_existing_directory(self):
        with tempfile.TemporaryDirectory() as path: self.backend.create_snapshot(path,"test")
        with self.assertRaises(FileNotFoundError): self.backend.create_snapshot("/not/a/real/path")
    def test_verify_bounds(self):
        for n in (0,101,True,1.5,"5"):
            with self.assertRaises(ValueError): self.backend.verify(n)
        self.backend.verify(100)
        self.assertIn("--verify-files-percent=100", self.calls[-1][0])
    def test_cli_errors_redact_secrets(self):
        def failed(command, **kwargs): return subprocess.CompletedProcess(command,2,"","password=hunter2")
        with self.assertRaises(StorageError) as caught: KopiaBackend(runner=failed).repository_status()
        self.assertNotIn("hunter2",str(caught.exception))
    def test_timeout(self):
        def timeout(command, **kwargs): raise subprocess.TimeoutExpired(command,1)
        with self.assertRaisesRegex(StorageError,"timed out"): KopiaBackend(runner=timeout).version()
    def test_redaction(self): self.assertNotIn("abc",_redact("secret-access-key=abc"))

class SeaweedTests(unittest.TestCase):
    def test_https_only(self):
        for url in ("http://localhost:9333","https://user:pass@example.org"):
            with self.assertRaises(ValueError): probe_http_endpoint("master",url)
    def test_requires_endpoint(self):
        with self.assertRaises(ValueError): seaweedfs_probes()
    @patch("urllib.request.urlopen")
    def test_probes_master_and_s3(self, mocked):
        class Response:
            status=200
            def __enter__(self): return self
            def __exit__(self,*args): return False
        mocked.return_value=Response()
        result=seaweedfs_probes("https://master.example:9333","https://s3.example:8333")
        self.assertEqual(len(result),2)
        self.assertTrue(all(x.reachable for x in result))
        self.assertEqual(mocked.call_count,2)

if __name__=="__main__": unittest.main()
