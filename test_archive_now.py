import os
import unittest
from unittest.mock import patch
from scripts import archive_now


class PipelineTests(unittest.TestCase):
    def config(self, **kw):
        base={"ARCHIVER_TRIGGER_URL":"https://example.invalid/webhook/archive-logs-now",
              "ARCHIVER_TRIGGER_TOKEN":"a"*48}
        base.update(kw)
        return patch.dict(os.environ, base, clear=True)

    def test_https_and_optional_cf(self):
        with self.config(CF_ACCESS_CLIENT_ID="id",CF_ACCESS_CLIENT_SECRET="secret"):
            url, headers=archive_now.configuration()
            self.assertTrue(url.startswith("https://"))
            self.assertEqual(headers["Authorization"],"Bearer "+"a"*48)
            self.assertEqual(headers["CF-Access-Client-Secret"],"secret")
        with self.config(CF_ACCESS_CLIENT_ID="id"):
            with self.assertRaises(ValueError): archive_now.configuration()

    def test_reject_insecure_or_embedded_secrets(self):
        for url in ("http://example.invalid/path","https://user:pw@example.invalid/","https://example.invalid/?key=secret"):
            with self.config(ARCHIVER_TRIGGER_URL=url):
                with self.assertRaises(ValueError):archive_now.configuration()

    def test_wait_for_confirmed_success(self):
        with self.config(GITHUB_EVENT_NAME="workflow_dispatch",GITHUB_RUN_ID="42",GITHUB_RUN_ATTEMPT="1"), \
             patch.object(archive_now,"call",side_effect=[{"status":"queued"},{"status":"running"},{"status":"completed","uploaded":2}]) as call, \
             patch.object(archive_now.time,"sleep"), patch("builtins.print"):
            archive_now.main()
            self.assertEqual([x.args[2] for x in call.call_args_list],["scan","status","status"])
            self.assertEqual([x.args[3] for x in call.call_args_list],["github-42-1"]*3)

    def test_partial_is_not_success(self):
        with self.config(GITHUB_EVENT_NAME="workflow_dispatch",GITHUB_RUN_ID="42"), \
             patch.object(archive_now,"call",return_value={"status":"partial","waitingUpload":1}), patch("builtins.print"):
            with self.assertRaises(RuntimeError):archive_now.main()

    def test_non_request_push_refused(self):
        with patch.dict(os.environ,{"GITHUB_EVENT_NAME":"push","BEFORE":"a"*40,"AFTER":"b"*40},clear=True), \
             patch.object(archive_now.subprocess,"check_output",return_value="M\tarchiver.py\n"):
            with self.assertRaises(ValueError):archive_now.validate_git_request()


if __name__=="__main__":unittest.main()
