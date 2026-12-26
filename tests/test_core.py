import io,json,hashlib,os
from pathlib import Path
import subprocess,sys,tempfile,unittest
from unittest.mock import patch
from loglens.core import (BudgetReader,Cancelled,MAX_LINE_BYTES,MIB,analyze_files,parse_line,parse_offset,parse_stamp)
from loglens.redact import Redactor,cluster_key
from loglens.labels import format_report


class Redaction(unittest.TestCase):
    def test_password_token_api_and_env(self):
        data='password="secret phrase" API key=shortsecret DISCORD_TOKEN=envsecret AWS_SECRET_ACCESS_KEY=awssecret --password flagsecret token is wordsecret client secret: endsecret'
        safe=Redactor().apply(data)
        for secret in ['secret phrase','shortsecret','envsecret','awssecret','flagsecret','wordsecret','endsecret']:self.assertNotIn(secret,safe)
    def test_headers(self):
        for raw in ('Authorization: Bearer short_token','proxy-authorization: Digest user=joe, response="private"','Cookie: session=x; other=y','Set-Cookie: password=foo; token=bar'):
            self.assertEqual(Redactor().apply(raw),'<SENSITIVE_HEADER>')
    def test_known_token_shapes(self):
        data='ghp_abcdefghijklmnopqrstuvwxyz123456 sk-proj-ABCDEF0123456789abcd xoxb-abcdefghijklmnop eyJabcdef.abcde12345.abcdef12345'
        safe=Redactor().apply(data)
        for secret in data.split():self.assertNotIn(secret,safe)
    def test_email_ip_uuid_paths_urls(self):
        data='person@example.com 192.0.2.1 2001:db8::1 12345678-1234-1234-1234-123456789abc /home/Alice/private.log C:\\Users\\Bob\\secret.txt https://alice:pass@example.com/private?token=short'
        safe=Redactor().apply(data)
        for secret in ('person@example.com','192.0.2.1','2001:db8::1','12345678-1234-1234-1234-123456789abc','Alice','Bob','alice:pass','token=short'):self.assertNotIn(secret,safe)
    def test_multiline_private_key(self):
        r=Redactor();self.assertEqual(r.apply('-----BEGIN PRIVATE KEY-----'),'<PRIVATE_KEY_BLOCK>');self.assertEqual(r.apply('short-key-fragment'),'<PRIVATE_KEY_BLOCK>');self.assertEqual(r.apply('-----END PRIVATE KEY-----'),'<PRIVATE_KEY_BLOCK>');self.assertEqual(r.apply('next line'),'next line')
    def test_controls(self):self.assertEqual(Redactor().apply('\x1b[31mERROR\u202e\x1b[0m\x00'),'ERROR')
    def test_cluster_dynamic_ids_duration(self):
        a=cluster_key(Redactor().apply('Slow request_id=abc duration=123ms pid=1'))
        b=cluster_key(Redactor().apply('Slow request_id=xyz duration=456ms pid=2'))
        self.assertEqual(a,b);self.assertNotEqual(cluster_key('HTTP 401'),cluster_key('HTTP 503'))


class Parsing(unittest.TestCase):
    def test_iso_utc_normalization(self):
        p=parse_line('2026-01-02T03:04:05.123+03:00 ERROR bad');self.assertEqual((p.level,p.basis,p.hour,p.message),('error','utc','2026-01-02T00:00:00+00:00','bad'))
    def test_naive_not_guessed(self):
        p=parse_line('2026-01-02 03:04:05,123 WARN slow');self.assertEqual(p.basis,'local-unspecified');self.assertEqual(p.hour,'2026-01-02T03:00:00')
        q=parse_line('2026-01-02 03:04:05 WARN slow',parse_offset('+03:00'));self.assertEqual(q.basis,'utc-assumed');self.assertEqual(q.hour,'2026-01-02T00:00:00+00:00')
    def test_minecraft_thread_and_time_only(self):
        p=parse_line('[12:34:56] [Server thread/ERROR]: failed');self.assertEqual(p.level,'error');self.assertEqual(p.message,'failed');self.assertIsNone(p.timestamp)
    def test_syslog_missing_year(self):p=parse_line('Jan  2 03:04:05 ERROR failed');self.assertEqual(p.level,'error');self.assertIsNone(p.timestamp)
    def test_json_extras_not_exposed(self):
        p=parse_line('{"timestamp":"2026-01-02T00:00:00Z","level":"ERROR","message":"oops","session":"not visible"}');self.assertEqual(p.message,'oops');self.assertEqual(p.level,'error');self.assertEqual(p.basis,'utc')
    def test_no_message_json(self):self.assertEqual(parse_line('{"level":"error","password":"secret"}').message,'<structured log without text message>')
    def test_info_not_error_by_word(self):self.assertEqual(parse_line('INFO no error found').level,'info');self.assertEqual(parse_line('this sentence mentions error').level,'unknown')
    def test_exception_prefix(self):self.assertEqual(parse_line('ValueError: bad value').level,'error')
    def test_level_field(self):self.assertEqual(parse_line('level=WARN disk full').message,'disk full')
    def test_timezone_validation(self):
        for text in ['UTC','+15:00','+03:65','+14:30','3:00']:
            with self.assertRaises(ValueError):parse_offset(text)
        self.assertIsNone(parse_offset(None));self.assertEqual(parse_stamp('invalid'),(None,'unknown',None))
    def test_date_only_not_timestamp(self):self.assertEqual(parse_stamp('2026-01-02'),(None,'unknown',None))


class Files(unittest.TestCase):
    def setUp(self):self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
    def tearDown(self):self.tmp.cleanup()
    def log(self,name,content):
        path=self.root/name;path.write_bytes(content.encode() if isinstance(content,str) else content);return path
    def test_group_before_redacted_sample(self):
        path=self.log('private-name.log','2026-01-02T03:00:01+03:00 ERROR login token=aaa from 10.1.1.1\n2026-01-02T00:00:02Z ERROR login token=bbb from 10.1.1.2\nINFO fine\n')
        original=hashlib.sha256(path.read_bytes()).digest();result=analyze_files([path]);self.assertEqual(result.level_counts['error'],2);self.assertEqual(result.level_counts['info'],1);self.assertEqual(len(result.clusters),1)
        cluster=result.sorted_clusters()[0];self.assertEqual(cluster.count,2);self.assertEqual(cluster.sample,'login token=<REDACTED> from <IP>');self.assertEqual(result.timeline[('utc','2026-01-02T00:00:00+00:00')]['error'],2)
        exported=result.to_json();self.assertNotIn(str(path),exported);self.assertNotIn('private-name',exported);self.assertNotIn('aaa',exported);self.assertEqual(hashlib.sha256(path.read_bytes()).digest(),original)
    def test_cross_file_group(self):
        a=self.log('a.log','ERROR disk failed\n');b=self.log('b.log','ERROR disk failed\n');result=analyze_files([a,b]);self.assertEqual(result.sorted_clusters()[0].count,2);self.assertEqual(result.sorted_clusters()[0].sources,{'file-1','file-2'})
    def test_all_levels(self):
        p=self.log('a.log','DEBUG test\nINFO good\n');self.assertEqual(len(analyze_files([p]).clusters),0);self.assertEqual(len(analyze_files([p],all_levels=True).clusters),2)
    def test_multiline_pem_suppressed_even_non_error_prefix(self):
        p=self.log('a.log','INFO -----BEGIN PRIVATE KEY-----\nERROR short-private-fragment\nINFO -----END PRIVATE KEY-----\nERROR after\n');result=analyze_files([p]);self.assertNotIn('short-private-fragment',result.to_json());self.assertIn('<PRIVATE_KEY_BLOCK>',result.to_json());self.assertIn('after',result.to_json())
    def test_long_line_skipped_not_partial_exposed(self):
        p=self.log('a.log','ERROR token=longsecret'+('a'*MAX_LINE_BYTES*2)+'\nERROR next\n');r=analyze_files([p]);self.assertFalse(r.complete);self.assertEqual(r.sources[0].long_or_partial_skipped,1);self.assertEqual(r.level_counts['error'],1);self.assertNotIn('longsecret',r.to_json());self.assertEqual(r.sorted_clusters()[0].sample,'next')
    def test_per_file_budget_strict_unterminated_fragment(self):
        p=self.log('a.log',b'ERROR good\n'+b'a'*(MIB+100));r=analyze_files([p],1);self.assertEqual(r.sources[0].bytes_read,MIB);self.assertEqual(r.sources[0].status,'byte_budget_reached');self.assertFalse(r.complete)
    def test_total_budget_strict(self):
        with patch('loglens.core.MAX_TOTAL_BYTES',1024):
            a=self.log('a.log','ERROR one\n'*200);b=self.log('b.log','ERROR two\n');r=analyze_files([a,b]);self.assertEqual(sum(s.bytes_read for s in r.sources),1024);self.assertEqual(r.sources[1].status,'total_budget_reached')
    def test_last_line_no_newline_at_eof(self):
        p=self.log('a.log','ERROR last');r=analyze_files([p]);self.assertTrue(r.complete);self.assertEqual(r.sorted_clusters()[0].sample,'last')
    def test_binary_and_utf16_skip(self):
        for content in [b'\x1f\x8babc',b'\xff\xfeE\x00R\x00',b'PK\x03\x04abc',b'\x00binary']:
            p=self.log('a.log',content);r=analyze_files([p]);self.assertEqual(r.sources[0].status,'unsupported_binary_or_encoding');self.assertFalse(r.clusters)
    def test_decoding_replacement_incomplete(self):
        p=self.log('a.log',b'ERROR bad \xff text\n');r=analyze_files([p]);self.assertEqual(r.sources[0].decoding_replacements,1);self.assertFalse(r.complete)
    def test_duplicate_and_symlink_skipped(self):
        p=self.log('a.log','ERROR one\n');link=self.root/'link.log'
        try:link.symlink_to(p)
        except OSError:self.skipTest('links unavailable')
        r=analyze_files([p,p,link]);self.assertEqual([s.status for s in r.sources],['complete','duplicate_file','inaccessible_or_link']);self.assertEqual(r.level_counts['error'],1)
    def test_cancel(self):
        p=self.log('a.log','ERROR one\n');
        with self.assertRaises(Cancelled):analyze_files([p],cancelled=lambda:True)
    def test_cluster_and_timeline_bound(self):
        p=self.log('a.log','2026-01-02T00:00:00Z ERROR one\n2026-01-02T01:00:00Z ERROR two\n')
        with patch('loglens.core.MAX_CLUSTERS',1),patch('loglens.core.MAX_TIMELINE_BUCKETS',1):r=analyze_files([p]);self.assertEqual(r.cluster_overflow_lines,1);self.assertEqual(r.timeline_overflow_lines,1);self.assertFalse(r.complete)
    def test_budget_reader_caps_prefetch(self):
        source=io.BytesIO(b'a'*10000);raw=BudgetReader(source,17)
        with io.BufferedReader(raw) as stream:self.assertEqual(stream.peek(1),b'a'*17);self.assertEqual(stream.read(),b'a'*17)
        self.assertEqual(raw.bytes_read,17);self.assertEqual(source.tell(),17)
    def test_cli_json_real(self):
        p=self.log('private.log','ERROR password=smallsecret\n');r=subprocess.run([sys.executable,'-m','loglens',str(p),'--json'],capture_output=True,text=True,timeout=10);self.assertEqual(r.returncode,0);self.assertNotIn('smallsecret',r.stdout);self.assertNotIn('private.log',r.stdout);self.assertEqual(json.loads(r.stdout)['level_counts']['error'],1)
    def test_format_caution(self):
        p=self.log('a.log','ERROR issue\n');self.assertIn('не установленная причина',format_report(analyze_files([p]),'ru'))

if __name__=='__main__':unittest.main()
