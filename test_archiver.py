import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from archiver import Store, terminal, validate, hashes, download_jobs, upload_jobs, Unavailable, Drive, N8n, DeferredDownload

BASE = {"id":"100001","workflowId":"w1","startedAt":"2026-12-27T20:31:00Z",
        "stoppedAt":"2026-12-27T20:32:00Z","status":"success","finished":True,
        "workflowData":{"name":"ExampleWorkflow"}}
RAW = b'{ "id":"100001", "workflowId":"w1", "startedAt":"2026-12-27T20:31:00Z","status":"success","workflowData":{"name":"ExampleWorkflow"},"data":{"runData":{"foo":[],"Foo":[]}} }'

class FakeN8n:
    def __init__(self, content=RAW, fail=False):
        self.content = content
        self.fail = fail
        self.calls = 0

    def download(self, eid, path, remaining):
        self.calls += 1
        if self.fail:
            raise Unavailable("n8n HTTP 404")
        if len(self.content) > remaining:
            raise RuntimeError("Spool limit reached")
        path.write_bytes(self.content)

class FakeDrive:
    def __init__(self, fail=False):
        self.calls = 0
        self.fail = fail

    def upload(self, row):
        self.calls += 1
        if self.fail:
            raise RuntimeError("Drive unavailable")
        return "google-id"

class CoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.dir = Path(self.temp.name)
        self.spool = self.dir / "spool"
        self.spool.mkdir()
        self.store = Store(self.dir / "state.sqlite")

    def tearDown(self):
        self.store.db.close()
        self.temp.cleanup()

    def add(self):
        self.store.discover([BASE], {"w1"}, set())

    def row(self):
        return self.store.db.execute("SELECT * FROM jobs WHERE id=?", (BASE["id"],)).fetchone()


    def test_api_download_size_guard_blocks_the_confirmed_oom_case(self):
        source = N8n.__new__(N8n)
        source.max_api_bytes = 100 * 1024 ** 2
        meta = {**BASE, "jsonSizeBytes": 231973938}
        with patch.object(source, "metadata", return_value=meta) as metadata, patch.object(source, "get") as full:
            with self.assertRaises(DeferredDownload) as error:
                source.download(BASE["id"], self.spool / "blocked.json", 10 ** 9)
            metadata.assert_called_once_with(BASE["id"])
            full.assert_not_called()
            self.assertEqual(error.exception.size, 231973938)
        self.assertEqual(list(self.spool.iterdir()), [])

    def test_unknown_api_size_fails_closed(self):
        source = N8n.__new__(N8n)
        source.max_api_bytes = 100 * 1024 ** 2
        for size in (None, 0, "123", True, -1):
            with patch.object(source, "metadata", return_value={**BASE, "jsonSizeBytes": size}), patch.object(source, "get") as full:
                with self.assertRaises(DeferredDownload):
                    source.download(BASE["id"], self.spool / "blocked.json", 10 ** 9)
                full.assert_not_called()

    def test_small_metadata_allows_exact_byte_stream(self):
        source = N8n.__new__(N8n)
        source.max_api_bytes = 100 * 1024 ** 2
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def iter_content(self, chunk_size): yield RAW
        path = self.spool / "small.json"
        with patch.object(source, "metadata", return_value={**BASE, "jsonSizeBytes": len(RAW)}), patch.object(source,"get",return_value=Response()) as full:
            source.download(BASE["id"], path, 10 ** 6)
            full.assert_called_once_with("/executions/" + BASE["id"], params={"includeData": "true"}, stream=True)
        self.assertEqual(path.read_bytes(), RAW)

    def test_deferred_repair_identity_preserved_and_no_automatic_retry(self):
        self.add()
        self.store.update(BASE["id"], drive_id="legacy-id", repair_checksum="legacy-md5", repair_size=123)
        source = N8n.__new__(N8n)
        source.max_api_bytes = 100 * 1024 ** 2
        with patch.object(source, "metadata", return_value={**BASE, "jsonSizeBytes": 231973938}), patch.object(source, "get") as full:
            self.assertEqual(download_jobs(source, self.store, self.spool, 100, 10 ** 9, {"w1"}, set()), 0)
            full.assert_not_called()
        row = self.row()
        self.assertEqual(row["status"], "deferred")
        self.assertEqual(row["repair_checksum"], "legacy-md5")
        self.assertEqual(row["drive_id"], "legacy-id")
        self.assertEqual(row["archive_complete"], 0)
        self.assertEqual(self.store.queue("pending", 100, {"w1"}, set()), [])
        self.assertEqual(self.store.queue_purge(100, {"w1"}, set()), [])
        self.store.retry_deferred(BASE["id"], {"w1"}, set())
        self.assertEqual(self.row()["status"], "pending")
        self.assertEqual(self.row()["repair_checksum"], "legacy-md5")

    def test_terminal_statuses_and_late_completion(self):
        for status in ("new","running","waiting"):
            self.assertFalse(terminal({**BASE,"status":status}))
        for status in ("canceled","error","success","crashed"):
            self.assertTrue(terminal({"status":status}))
        self.assertTrue(terminal({"finished":False,"stoppedAt":"2026-12-27T10:00:00Z"}))
        self.assertEqual(self.store.discover([{**BASE,"status":"running"}],{"w1"},set()),0)
        self.assertEqual(self.store.discover([BASE],{"w1"},set()),1)

    def test_filter_and_dedup(self):
        self.assertEqual(self.store.discover([BASE], set(), set()),0)
        self.assertEqual(self.store.discover([BASE], {"other"}, set()),0)
        self.assertEqual(self.store.discover([BASE], {"w1"}, {"w1"}),0)
        self.assertEqual(self.store.discover([BASE,BASE],{"w1"},set()),1)
        self.assertEqual(self.store.discover([BASE],{"w1"},set()),0)

    def test_exact_bytes_and_checksum(self):
        self.add()
        self.assertEqual(download_jobs(FakeN8n(),self.store,self.spool,100,10**6,{"w1"},set()),1)
        row=self.row()
        self.assertEqual(row["status"],"downloaded")
        self.assertEqual(Path(row["path"]).read_bytes(), RAW)
        self.assertEqual(row["name"],"ExampleWorkflow__2026-12-27_20-31-00__execution_100001.json")
        self.assertEqual(row["checksum"],hashlib.md5(RAW).hexdigest())
        self.assertEqual(row["month"],"2026-12")

    def test_partial_or_wrong_data_rejected(self):
        self.add()
        source=FakeN8n(b'{"id":"wrong"}')
        self.assertEqual(download_jobs(source,self.store,self.spool,100,10**6,{"w1"},set()),0)
        self.assertEqual(self.row()["status"],"pending")
        self.assertEqual(list(self.spool.iterdir()),[])

    def test_pruned_execution_detected(self):
        self.add()
        download_jobs(FakeN8n(fail=True),self.store,self.spool,100,10**6,{"w1"},set())
        self.assertEqual(self.row()["status"],"missing")
        self.assertIn("404",self.row()["reason"])

    def test_spool_cap(self):
        self.add()
        self.assertEqual(download_jobs(FakeN8n(),self.store,self.spool,100,1,{"w1"},set()),0)
        self.assertEqual(self.row()["status"],"pending")
        self.assertEqual(list(self.spool.iterdir()),[])

    def test_recovery_after_rename_before_sqlite_commit(self):
        self.add()
        path = self.spool / (hashlib.sha256(BASE["id"].encode()).hexdigest()+".json")
        path.write_bytes(RAW)
        fake=FakeN8n()
        self.assertEqual(download_jobs(fake,self.store,self.spool,100,10**6,{"w1"},set()),1)
        self.assertEqual(fake.calls,0)
        self.assertEqual(self.row()["status"],"downloaded")

    def test_failed_upload_preserves_bytes_and_retries_after_restart(self):
        self.add()
        download_jobs(FakeN8n(),self.store,self.spool,100,10**6,{"w1"},set())
        path=Path(self.row()["path"])
        self.assertEqual(upload_jobs(FakeDrive(fail=True),self.store,100,{"w1"},set()),0)
        self.assertEqual(path.read_bytes(),RAW)
        self.store.db.close()
        self.store=Store(self.dir/"state.sqlite")
        self.store.update(BASE["id"],retry_at=0)
        self.assertEqual(upload_jobs(FakeDrive(),self.store,100,{"w1"},set()),1)
        self.assertEqual(self.row()["status"],"uploaded")
        self.assertFalse(path.exists())
        self.assertEqual(upload_jobs(FakeDrive(),self.store,100,{"w1"},set()),0)

    def test_remote_verification_rejects_bad_checksum(self):
        self.add()
        download_jobs(FakeN8n(),self.store,self.spool,100,10**6,{"w1"},set())
        d=Drive.__new__(Drive); d.ns="test"
        row=self.row()
        good={"size":str(row["size"]),"md5Checksum":row["checksum"],"parents":["parent"],
              "appProperties":{"archiveNamespace":"test","executionId":row["id"],"workflowId":row["workflow_id"]}}
        d.verify(good,row,"parent")
        with self.assertRaises(ValueError):
            d.verify({**good,"md5Checksum":"bad"},row,"parent")

    def test_removed_workflow_stops_pending_and_queued_uploads(self):
        self.add()
        fake=FakeN8n()
        self.assertEqual(download_jobs(fake,self.store,self.spool,100,10**6,{"other"},set()),0)
        self.assertEqual(fake.calls,0)
        self.assertEqual(download_jobs(fake,self.store,self.spool,100,10**6,{"w1"},set()),1)
        path=Path(self.row()["path"])
        drive=FakeDrive()
        self.assertEqual(upload_jobs(drive,self.store,100,{"other"},set()),0)
        self.assertEqual(upload_jobs(drive,self.store,100,{"w1"},{"w1"}),0)
        self.assertEqual(drive.calls,0)
        self.assertTrue(path.exists())
        self.assertEqual(upload_jobs(drive,self.store,100,{"w1"},set()),1)

    def test_instance_namespace_guard(self):
        self.store.bind_instance("instance-a")
        with self.assertRaises(ValueError):
            self.store.bind_instance("instance-b")

    def test_cursor_pagination_and_repeated_cursor_guard(self):
        class Response:
            def __init__(self,page):self.page=page
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def json(self):return self.page
        source=N8n.__new__(N8n)
        with patch.object(source,"get",side_effect=[Response({"data":[BASE],"nextCursor":"abc"}),Response({"data":[],"nextCursor":None})]) as get:
            self.assertEqual(list(source.pages(2,"w1")),[[BASE],[]])
            self.assertEqual(get.call_args_list[1].kwargs["params"]["cursor"],"abc")
            self.assertEqual(get.call_args_list[0].kwargs["params"]["workflowId"],"w1")
        with patch.object(source,"get",side_effect=[Response({"data":[],"nextCursor":"abc"}),Response({"data":[],"nextCursor":"abc"})]):
            with self.assertRaises(RuntimeError):list(source.pages(3))

if __name__=="__main__":
    unittest.main()


