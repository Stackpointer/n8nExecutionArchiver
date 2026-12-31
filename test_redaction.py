import base64
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from urllib.parse import quote

from archiver import Store, download_jobs, upload_jobs, purge_jobs, hashes, Drive
from redaction import redact_file, RedactionError, MARK
from test_verified_purge import BASE, FULL, STUB, Source, Remote

SECRET = 'SYNTHETIC-only-credential-A7/+='
OTHER = 'SYNTHETIC-other-credential-Z8'
TOKEN = 'SYNTHETIC-bearer-credential-B7'


def fixture():
    body = {**FULL, 'data': {'resultData': {'runData': {
        'get PROVIDER_API_KEY': [{'data': {'main': [[{'json': {
            'name': 'PROVIDER_API_KEY', 'value': SECRET, 'other': 12
        }}]]}}],
        'query': [{'data': {'main': [[{'json': {
            'echo_before_discovery': OTHER,
            'url': 'https://example.invalid/quote?symbol=TEST&token='+quote(SECRET, safe=''),
            'headers': {'Authorization': 'Bearer '+TOKEN, 'Accept': 'application/json'},
            'plain': 'request failed: Authorization: Bearer '+TOKEN,
            'nested': [{'value': {'inner': OTHER}, 'key': 'EXAMPLE_API_KEY'}],
            'bare_echo': TOKEN,
            'escaped_echo': base64.b64encode(SECRET.encode()).decode(),
            'json_string': json.dumps({'api_key': OTHER}),
            'dynamic_'+SECRET: 'keep',
            'price': 23.45, 'tokenUsage': {'totalTokens': 14}, 'empty': None,
            'credential_reference': {'id': 'credential-reference', 'name': 'HTTP Header Auth'},
        }}]]}}]
    }}}}
    return body


class RedactionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.spool = self.root / 'spool'; self.spool.mkdir()
        self.store = Store(self.root / 'state.sqlite')
        self.store.discover([BASE], {'w1'}, set())
    def tearDown(self):
        self.store.db.close(); self.temp.cleanup()
    def row(self):
        return self.store.db.execute('SELECT * FROM jobs').fetchone()
    def download(self, source):
        return download_jobs(source,self.store,self.spool,1,100*1024**2,{'w1'},set())
    def test_nested_config_headers_urls_echoes(self):
        self.assertEqual(self.download(Source(fixture())),1)
        row=self.row(); self.assertEqual(row['redacted'],1); self.assertEqual(row['archive_complete'],0)
        path=Path(row['path']); self.assertTrue(path.name.endswith('.redacted.json'))
        raw=path.read_text(); decoded=json.loads(raw)
        for secret in (SECRET,OTHER,TOKEN,quote(SECRET,safe=''),base64.b64encode(SECRET.encode()).decode()):
            self.assertNotIn(secret,raw)
        d=decoded['data']['resultData']['runData']
        self.assertEqual(d['get PROVIDER_API_KEY'][0]['data']['main'][0][0]['json']['value'],MARK)
        j=d['query'][0]['data']['main'][0][0]['json']
        self.assertIn('symbol=TEST',j['url']); self.assertEqual(j['headers']['Accept'],'application/json')
        self.assertEqual(j['price'],23.45); self.assertEqual(j['tokenUsage']['totalTokens'],14)
        self.assertEqual(j['credential_reference']['id'],'credential-reference')
        self.assertEqual(row['checksum'],hashes(path)[1]); self.assertEqual(row['size'],hashes(path)[0])
        self.assertEqual(list(self.spool.iterdir()),[path])
    def test_redacted_upload_keeps_source_and_verifies_representation(self):
        source=Source(fixture()); self.assertEqual(self.download(source),1)
        class R(Remote):
            def upload(self,row):
                fid=super().upload(row)
                self.files[fid]['appProperties']['archiveRepresentation']='credential-redacted-v1'
                return fid
        d=R(self.store)
        self.assertEqual(upload_jobs(d,self.store,1,{'w1'},set()),1)
        self.assertEqual(self.row()['purge_state'],'unverified')
        self.assertEqual(purge_jobs(source,source,d,self.store,10,{'w1'},set()),0)
        self.assertEqual(source.calls,0)
        meta=d.get('drive-id'); d.verify(meta,self.row(),'parent')
        del meta['appProperties']['archiveRepresentation']
        with self.assertRaises(ValueError):d.verify(meta,self.row(),'parent')
    def test_preexisting_downloaded_raw_spool_cannot_upload_secret(self):
        path=self.spool/'old.json'; path.write_text(json.dumps(fixture())); size,md5=hashes(path)
        self.store.update(BASE['id'],status='downloaded',path=str(path),size=size,checksum=md5)
        class Inspect:
            def upload(inner,row):
                self.assertEqual(row['redacted'],1)
                text=Path(row['path']).read_text(); self.assertNotIn(SECRET,text); self.assertNotIn(OTHER,text)
                self.assertEqual(row['checksum'],hashes(Path(row['path']))[1]); return 'new-drive'
        self.assertEqual(upload_jobs(Inspect(),self.store,1,{'w1'},set()),1)
        self.assertFalse(path.exists())
    def test_header_only_provider_token_with_echo_before_header(self):
        # A provider header is itself sufficient evidence; no API-key config
        # row or URL may be present. Echo occurs before credential discovery.
        synthetic = 'SYNTHETIC-only-header-token-H7'
        d = {**FULL, 'early_error': 'error from vendor: '+synthetic,
             'data': {'resultData': {'runData': {'quote': [{'json': {
                 'request': {'headers': {'X-Finnhub-Token': synthetic}},
                 'plain_error': 'X-Finnhub-Token: '+synthetic,
                 'header_record': {'value': synthetic, 'name': 'X-Finnhub-Token'},
                 'quote': 24.7
             }}]}}}}
        self.assertEqual(self.download(Source(d)), 1)
        row = self.row(); raw = Path(row['path']).read_text()
        self.assertNotIn(synthetic, raw)
        self.assertEqual(row['redacted'], 1)
        self.assertEqual(json.loads(raw)['early_error'], 'error from vendor: '+MARK)
        self.assertEqual(json.loads(raw)['data']['resultData']['runData']['quote'][0]['json']['quote'], 24.7)

    def test_url_only_token_and_bearer_echo(self):
        synthetic = 'SYNTHETIC-query-bearer-Q7/+='
        d = {**FULL, 'echo': synthetic, 'log': 'Bearer '+synthetic,
             'request': 'https://example.invalid/path?price=12&access_token='+quote(synthetic,safe='')}
        self.assertEqual(self.download(Source(d)), 1)
        row = self.row(); raw = Path(row['path']).read_text()
        self.assertNotIn(synthetic, raw); self.assertNotIn(quote(synthetic,safe=''),raw)
        self.assertIn('price=12', raw)
        self.assertEqual(row['redacted'],1);self.assertEqual(row['archive_complete'],0)

    def test_conflicting_redacted_key_fails_closed(self):
        d=fixture(); d['conflict']={SECRET:'a',MARK:'b'}
        self.assertEqual(self.download(Source(d)),0)
        self.assertEqual(self.row()['status'],'deferred')
        self.assertEqual(self.row()['reason'],'REDACTION_UNSAFE')
        self.assertEqual(self.store.queue('downloaded',10,{'w1'},set()),[])
    def test_numeric_config_value_and_string_echo(self):
        d = {**FULL, 'echo': 'failed with 12345678',
             'config': {'key': 'PROVIDER_API_KEY', 'value': 12345678}}
        self.assertEqual(self.download(Source(d)), 1)
        result=json.loads(Path(self.row()['path']).read_text())
        self.assertEqual(result['config']['value'],MARK)
        self.assertEqual(result['echo'],'failed with '+MARK)

    def test_small_ambiguous_value_preserves_origin_and_no_upload(self):
        d={**FULL,'api_key':'xy'}; self.assertEqual(self.download(Source(d)),0)
        self.assertEqual(self.row()['status'],'deferred'); self.assertEqual(self.row()['reason'],'REDACTION_UNSAFE')
    def test_truncated_response_never_accepted(self):
        self.assertEqual(self.download(Source({**STUB,'api_key':SECRET})),0)
        self.assertFalse(self.row()['archive_complete'])
    def test_crash_after_redacted_rename_then_recover(self):
        original=self.spool/(hashlib.sha256(BASE['id'].encode()).hexdigest()+'.json')
        original.write_text(json.dumps(fixture())); transformed=original.with_suffix('.redacted.json')
        self.assertGreater(redact_file(original,transformed,10**6),0)
        self.assertEqual(self.download(Source()),1);self.assertEqual(self.row()['redacted'],1)
        self.assertFalse(original.exists()); self.assertTrue(transformed.exists())
    def test_large_stream_and_space_guard(self):
        path=self.root/'large.json'; out=self.root/'clean.json'
        with path.open('w') as f:
            f.write('{"data":[')
            for i in range(12000):
                if i:f.write(',')
                f.write(json.dumps({'message':'x'*900,'price':i,'echo':SECRET}))
            f.write('],"config":{"key":"PROVIDER_API_KEY","value":'+json.dumps(SECRET)+'}}')
        self.assertGreater(path.stat().st_size,10*1024**2)
        self.assertGreater(redact_file(path,out,20*1024**2),0)
        self.assertNotIn(SECRET.encode(),out.read_bytes());out.unlink()
        with self.assertRaises(RedactionError):redact_file(path,out,100)
        self.assertFalse(out.exists())

if __name__=='__main__':unittest.main()
