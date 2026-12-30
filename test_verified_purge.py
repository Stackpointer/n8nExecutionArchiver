import json
import tempfile
import unittest
from pathlib import Path
from archiver import Store, download_jobs, upload_jobs, purge_jobs, hashes, Unavailable, Drive, validate
BASE={"id":"100001","workflowId":"w1","startedAt":"2026-12-27T20:31:00Z","stoppedAt":"2026-12-27T20:32:00Z","status":"success","finished":True,"jsonSizeBytes":1234,"binaryDataSizeBytes":0,"workflowData":{"name":"ExampleWorkflow"}}
FULL={**BASE,"data":{"resultData":{"runData":{"node":[{"data":{"main":[[{"json":{"price":1}}]]}}]}}}}
STUB={**BASE,"jsonSizeBytes":232000000,"dataTooLargeToDisplay":True,"data":{"resultData":{"runData":{}}}}
class Source:
    def __init__(self,body=FULL):
        self.body=body;self.meta=dict(BASE);self.deleted=False;self.calls=0;self.fail=False;self.delete_uncertain=False
    def download(self,eid,path,remaining):path.write_text(json.dumps(self.body))
    def metadata(self,eid):
        if self.deleted:raise Unavailable("n8n HTTP 404")
        return self.meta
    def delete_execution(self,eid):
        self.calls+=1
        if self.fail:raise RuntimeError("n8n HTTP 403")
        self.deleted=True
        if self.delete_uncertain:raise RuntimeError("n8n HTTP 504")
        return True
class Remote:
    def __init__(self,store):
        self.store=store;self.ns="test";self.files={}
    def upload(self,row):
        self.store.update(row["id"],drive_parent="parent")
        fid="drive-id"
        self.files[fid]={"id":fid,"size":str(row["size"]),"md5Checksum":row["checksum"],"parents":["parent"],"appProperties":{"archiveNamespace":"test","executionId":row["id"],"workflowId":row["workflow_id"]}}
        return fid
    def get(self,fid):return self.files.get(fid)
    verify=Drive.verify
class PurgeTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.dir=Path(self.temp.name);self.spool=self.dir/"spool";self.spool.mkdir();self.store=Store(self.dir/"state.sqlite")
        self.store.discover([BASE],{"w1"},set());self.source=Source();self.remote=Remote(self.store)
    def tearDown(self):
        self.store.db.close();self.temp.cleanup()
    def row(self):return self.store.db.execute("SELECT * FROM jobs WHERE id=?", (BASE["id"],)).fetchone()
    def archive(self,body=FULL):
        self.source.body=body
        self.assertEqual(download_jobs(self.source,self.store,self.spool,10,10**8,{"w1"},set()),1)
        self.assertEqual(upload_jobs(self.remote,self.store,10,{"w1"},set()),1)
    def purge(self,allow={"w1"},deny=set()):
        return purge_jobs(self.source,self.source,self.remote,self.store,10,allow,deny)
    def test_stub_never_uploaded_or_deleted(self):
        self.source.body=STUB
        self.assertEqual(download_jobs(self.source,self.store,self.spool,10,10**8,{"w1"},set()),0)
        self.assertEqual(self.row()["status"],"pending");self.assertEqual(self.purge(),0);self.assertEqual(self.source.calls,0)
    def test_verified_full_purge_and_idempotency(self):
        self.archive();self.assertEqual(self.row()["archive_complete"],1);self.assertEqual(self.purge(),1)
        self.assertEqual(self.row()["purge_state"],"deleted");self.assertEqual(self.purge(),0);self.assertEqual(self.source.calls,1)
    def test_drive_checksum_failure_stops_delete(self):
        self.archive();self.remote.files["drive-id"]["md5Checksum"]="bad";self.assertEqual(self.purge(),0);self.assertEqual(self.source.calls,0)
    def test_missing_drive_file_stops_delete(self):
        self.archive();self.remote.files.clear();self.assertEqual(self.purge(),0);self.assertEqual(self.source.calls,0)
    def test_wrong_workflow_or_running_stops_delete(self):
        self.archive();self.source.meta["workflowId"]="other";self.assertEqual(self.purge(),0);self.assertEqual(self.source.calls,0)
        self.store.update(BASE["id"],purge_retry_at=0);self.source.meta["workflowId"]="w1";self.source.meta["status"]="running";self.assertEqual(self.purge(),0);self.assertEqual(self.source.calls,0)
    def test_exclusion_stops_delete(self):
        self.archive();self.assertEqual(self.purge({"w1"},{"w1"}),0);self.assertEqual(self.source.calls,0)
    def test_legacy_upload_not_purged(self):
        self.store.update(BASE["id"],status="uploaded",drive_id="old",size=5,checksum="old")
        self.assertEqual(self.purge(),0);self.assertEqual(self.source.calls,0)
        self.store.request_repair(BASE["id"],{"w1"},set());self.assertEqual(self.row()["status"],"pending");self.assertEqual(self.row()["repair_checksum"],"old")
    def test_binary_or_empty_run_data_keeps_source(self):
        self.archive({**FULL,"binaryDataSizeBytes":12});self.assertEqual(self.row()["archive_complete"],0);self.assertEqual(self.purge(),0)
    def test_uncertain_delete_checked_before_retry(self):
        self.archive();self.source.delete_uncertain=True
        self.assertEqual(self.purge(),0);self.assertEqual(self.source.calls,1)
        self.store.update(BASE["id"],purge_retry_at=0);self.assertEqual(self.purge(),0)
        self.assertEqual(self.source.calls,1);self.assertEqual(self.row()["purge_state"],"source_missing")
    def test_empty_run_data_archive_is_not_purgeable(self):
        self.archive({**BASE,"data":{"resultData":{"runData":{}}}});self.assertEqual(self.row()["archive_complete"],0);self.assertEqual(self.purge(),0)
class RepairTests(unittest.TestCase):
    def test_repairs_only_confirmed_truncated_placeholder(self):
        import sys,types,hashlib
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as td:
            store=Store(Path(td)/"test.sqlite");spool=Path(td)/"spool";spool.mkdir();store.discover([BASE],{"w1"},set())
            raw=json.dumps(STUB).encode();meta={"id":"old","size":str(len(raw)),"md5Checksum":hashlib.md5(raw).hexdigest(),"parents":["parent"],"appProperties":{"archiveNamespace":"test","executionId":BASE["id"],"workflowId":"w1"}}
            store.update(BASE["id"],status="uploaded",drive_id="old",size=len(raw),checksum=meta["md5Checksum"])
            store.request_repair(BASE["id"],{"w1"},set())
            source=Source(FULL)
            self.assertEqual(download_jobs(source,store,spool,1,10000000,{"w1"},set()),1)
            class FakeMedia:
                def __init__(self,path,**kwargs): self.path=path
            class API:
                def get_media(self,fileId):
                    return types.SimpleNamespace(execute=lambda **kw:raw)
                def update(self,fileId,media_body,fields):
                    content=Path(media_body.path).read_bytes()
                    meta.update(size=str(len(content)),md5Checksum=hashlib.md5(content).hexdigest())
                    return types.SimpleNamespace(next_chunk=lambda **kw:(None,meta))
            d=Drive.__new__(Drive);d.store=store;d.ns="test";d.root_name="root";d.api=API()
            d.create_folder=lambda key,name,parent=None:"parent"
            d.get=lambda fid: dict(meta)
            http=types.ModuleType("googleapiclient.http");http.MediaFileUpload=FakeMedia
            errors=types.ModuleType("googleapiclient.errors");errors.HttpError=type("HttpError",(Exception,),{})
            pkg=types.ModuleType("googleapiclient")
            with patch.dict(sys.modules,{"googleapiclient":pkg,"googleapiclient.http":http,"googleapiclient.errors":errors}):
                self.assertEqual(upload_jobs(d,store,1,{"w1"},set()),1)
            row=store.db.execute("SELECT * FROM jobs").fetchone()
            self.assertEqual(row["drive_id"],"old");self.assertEqual(row["archive_complete"],1);self.assertEqual(row["purge_state"],"eligible");self.assertEqual(meta["md5Checksum"],row["checksum"])
            store.db.close()
class ImmediateTests(unittest.TestCase):
    def test_purge_invoked_after_durable_upload(self):
        with tempfile.TemporaryDirectory() as td:
            store=Store(Path(td)/"test.sqlite");spool=Path(td)/"spool";spool.mkdir();store.discover([BASE],{"w1"},set())
            src=Source();remote=Remote(store);download_jobs(src,store,spool,1,10000000,{"w1"},set())
            def after(eid):
                row=store.db.execute("SELECT * FROM jobs WHERE id=?", (eid,)).fetchone()
                self.assertEqual(row["status"],"uploaded")
                self.assertEqual(row["purge_state"],"eligible")
                self.assertEqual(purge_jobs(src,src,remote,store,1,{"w1"},set(),only_id=eid),1)
            self.assertEqual(upload_jobs(remote,store,1,{"w1"},set(),after_upload=after),1)
            self.assertEqual(src.calls,1);self.assertEqual(store.db.execute("SELECT purge_state FROM jobs").fetchone()[0],"deleted")
            store.db.close()

if __name__=="__main__": unittest.main()
