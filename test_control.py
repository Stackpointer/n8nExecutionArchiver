import json
import threading
import time
import unittest
from urllib.request import Request, urlopen
from urllib.error import HTTPError

from control import ScanRequests, start_control
from archiver import Store
from pathlib import Path
from tempfile import TemporaryDirectory


class ControlTests(unittest.TestCase):
    def setUp(self):
        self.queue = ScanRequests()
        self.token = "a" * 48
        self.server = start_control(self.queue, self.token, port=0)
        self.url = "http://127.0.0.1:" + str(self.server.server_address[1]) + "/control"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def post(self, action, request_id, key=None, **extra):
        r = Request(self.url, data=json.dumps({"action": action, "requestId": request_id, **extra}).encode(),
                    headers={"Authorization": "Bearer " + (key if key is not None else self.token)},
                    method="POST")
        try:
            with urlopen(r, timeout=2) as res:
                return res.status, json.load(res)
        except HTTPError as e:
            return e.code, json.load(e)

    def test_auth_and_no_arbitrary_workflow(self):
        self.assertEqual(self.post("scan", "abc", key="wrong")[0], 401)
        self.assertEqual(self.post("scan", "abc", workflowId="no")[0], 400)
        self.assertEqual(self.post("scan", "../abc")[0], 400)
        self.assertEqual(self.queue.begin(), [])

    def test_idempotent_request_and_status(self):
        self.assertEqual(self.post("status", "a")[0], 404)
        self.assertEqual(self.post("scan", "a")[1]["status"], "queued")
        self.assertEqual(self.post("scan", "a")[1]["status"], "queued")
        self.assertEqual(self.queue.begin(), ["a"])
        self.assertEqual(self.post("scan", "a")[1]["status"], "running")
        self.queue.finish(["a"], "completed", uploaded=3)
        self.assertEqual(self.post("status", "a")[1]["uploaded"], 3)
        self.assertEqual(self.queue.begin(), [])

    def test_inflight_new_requests_coalesce_next_pass(self):
        self.post("scan", "a")
        first = self.queue.begin()
        self.post("scan", "b")
        self.post("scan", "c")
        self.queue.finish(first, "completed")
        self.assertEqual(self.queue.begin(), ["b", "c"])
        self.queue.finish(["b","c"], "partial", waitingUpload=1)
        self.assertEqual(self.post("status", "c")[1]["status"], "partial")

    def test_queue_wakes_sleeping_worker_immediately(self):
        done = threading.Event()
        waiter = threading.Thread(target=lambda: (self.queue.wait(30), done.set()))
        waiter.start()
        self.post("scan", "wake")
        self.assertTrue(done.wait(1))
        waiter.join()

    def test_no_weak_secret(self):
        with self.assertRaises(ValueError):
            start_control(self.queue, "short", port=0)

    def test_queue_capacity(self):
        q = ScanRequests(maximum=1)
        self.assertIsNotNone(q.request("one"))
        self.assertIsNone(q.request("two"))
        ids=q.begin()
        q.finish(ids,"completed")
        self.assertIsNotNone(q.request("two"))

    def test_manual_newest_and_scheduled_oldest(self):
        with TemporaryDirectory() as td:
            store=Store(Path(td)/"test.sqlite")
            for eid, timestamp in [("1","2026-01-01"),("2","2026-01-02")]:
                store.discover([{"id":eid,"workflowId":"w","status":"success","startedAt":timestamp}], {"w"}, set())
            self.assertEqual(store.queue("pending",1,{"w"},set())[0]["id"],"1")
            self.assertEqual(store.queue("pending",1,{"w"},set(),True)[0]["id"],"2")
            store.db.close()


if __name__ == "__main__":
    unittest.main()
