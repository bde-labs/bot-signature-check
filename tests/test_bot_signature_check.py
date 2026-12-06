from __future__ import annotations
import copy
import json
import io
import subprocess
import sys
import unittest
from unittest.mock import patch
from bot_signature_check import sf
from bot_signature_check import cli
from bot_signature_check.checker import check, InputError
from bot_signature_check.uri import authority, normalize_url

with open('samples/valid.json', encoding='utf-8') as f: VALID = json.load(f)
NOW = 1767225600

def changed():
    r = copy.deepcopy(VALID)
    r.pop('expect_base_sha256', None)
    return r

def findings(r, category, severity):
    return [f for f in r['findings'] if f['check_id'] == category and f['severity'] == severity]

class CheckerTests(unittest.TestCase):
    def test_vector_e21_valid_and_warnings(self):
        r = check(VALID, NOW)
        self.assertEqual((r['signatures'][0]['byte_length'], r['signatures'][0]['sha256']), (371, VALID['expect_base_sha256']))
        self.assertFalse(any(f['severity'] == 'error' for f in r['findings']))
        self.assertEqual(len(findings(r, 'profile', 'warning')), 2)
        self.assertIn('3122064000', str(r['findings']))
        self.assertIn('https://signature-agent.test/', str(r['findings']))
    def test_vector_e21_august_draft_wrong_key_label(self):
        r = changed(); r['headers']['Signature-Input'][0] = r['headers']['Signature-Input'][0].replace('key="sig2"', 'key="agent2"'); r['headers']['Signature-Agent'] = ['agent2="https://signature-agent.test"']
        self.assertTrue(findings(check(r, NOW), 'signature-agent', 'error'))
    def test_vector_e22_legacy_form_and_expiry(self):
        r = changed(); h = r['headers']; h['Signature-Agent'] = ['"https://signature-agent.test"']; h['Signature-Input'] = ['sig2=("@authority" "signature-agent");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=1735693200;nonce="e8N7S2MFd/qrd6T2R3tdfAuuANngKI7LFtKYI/vowzk4lAZYadIX6wW25MwG7DCT9RUKAJ0qVkU0mEeLElW1qg==";tag="web-bot-auth"']
        out = check(r, NOW); self.assertEqual((out['signatures'][0]['byte_length'], out['signatures'][0]['sha256']), (349, 'b62db49f6a505017d42726e5ca3b8a074675f3ba82f872f3d71988c4d1814d70')); self.assertTrue(findings(out, 'time', 'error')); self.assertTrue(findings(out, 'signature-agent', 'warning')); self.assertIn('3500 seconds', str(check(r, 1735689700)))
    def test_authority_normalization_cases(self):
        for host, scheme, result in [('Example.COM:443','https','example.com'),('example.com:8443','https','example.com:8443'),('EXAMPLE.com:80','http','example.com'),('example.com:80','https','example.com:80'),('[2001:DB8::1]:443','https','[2001:db8::1]')]: self.assertEqual(authority(host, scheme), result)
    def test_profile_tag_other_skipped_and_missing_tag_error(self):
        r = changed(); r['headers']['Signature-Input'][0] = r['headers']['Signature-Input'][0].replace('web-bot-auth', 'other'); del r['headers']['Signature-Agent']; self.assertFalse(any(x['severity'] == 'error' for x in check(r, NOW)['findings']))
        r['headers']['Signature-Input'][0] = r['headers']['Signature-Input'][0].replace(';tag="other"', ''); self.assertTrue(findings(check(r, NOW), 'profile', 'error'))
    def test_profile_required_anchor_keyid_window_and_signature_pairing(self):
        for old, new in [('@authority','@method'), (';created=1735689600',''), (';expires=4889289600',''), ('poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U','x'), ('expires=4889289600','expires=1735689600')]:
            r = changed(); r['headers']['Signature-Input'][0] = r['headers']['Signature-Input'][0].replace(old,new); self.assertTrue(findings(check(r,NOW),'profile','error'))
        r = changed(); del r['headers']['Signature']; self.assertTrue(findings(check(r,NOW),'profile','error'))
        del r['headers']['Signature-Input']; self.assertTrue(findings(check(r,NOW),'profile','error'))
        r = changed(); r['headers']['Signature'][0] += ', orphan=:AA==:'
        out = check(r, NOW)
        self.assertIn(('orphan', 'missing Signature-Input entry'), [(f['label'], f['message']) for f in findings(out, 'profile', 'error')])
        r = changed(); r['headers']['Signature-Input'][0] = r['headers']['Signature-Input'][0].replace('web-bot-auth', 'other'); del r['headers']['Signature-Agent']; del r['headers']['Signature']
        out = check(r, NOW)
        self.assertIn(('sig2', 'missing Signature entry'), [(f['label'], f['message']) for f in findings(out, 'profile', 'error')])
        r = changed(); r['headers']['Signature-Input'][0] = r['headers']['Signature-Input'][0].replace('web-bot-auth', 'other'); del r['headers']['Signature-Agent']; r['headers']['Signature'][0] += ', extra=:AA==:'
        out = check(r, NOW)
        self.assertIn(('extra', 'missing Signature-Input entry'), [(f['label'], f['message']) for f in findings(out, 'profile', 'error')])
        for old, new in [('"@authority" ', ''), (';keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"', ''), ('poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U', 'x' * 42), ('poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U', 'poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0Z')]:
            r = changed(); r['headers']['Signature-Input'][0] = r['headers']['Signature-Input'][0].replace(old, new)
            self.assertTrue(findings(check(r, NOW), 'profile', 'error'))
        r = changed(); r['headers']['Signature-Input'][0] = r['headers']['Signature-Input'][0].replace('expires=4889289600', 'expires=1735779600')
        self.assertIn('validity exceeds 24 hours', str(findings(check(r, NOW), 'profile', 'warning')))
    def test_signature_agent_errors_and_missing_header(self):
        for value in ['sig2="http://agent.example"','sig2="/jwks.json"','sig2="https://agent.example";type=directory','sig2=123']:
            r = changed(); r['headers']['Signature-Agent'] = [value]; self.assertTrue(findings(check(r,NOW),'signature-agent','error'))
        r = changed(); del r['headers']['Signature-Agent']; self.assertTrue(findings(check(r,NOW),'signature-agent','error'))
        r = changed(); r['headers']['Signature-Input'][0] = r['headers']['Signature-Input'][0].replace('"signature-agent";key="sig2"', '"signature-agent"')
        self.assertTrue(findings(check(r, NOW), 'signature-agent', 'error'))
    def test_signature_agent_identity_normalization_and_duplicate_warning(self):
        for raw, result in [('HTTPS://Signature-Agent.TEST:443/a/./b/../jwks.json?x=1','https://signature-agent.test/a/jwks.json'),('https://signature-agent.test','https://signature-agent.test/'),('https://signature-agent.test/%7euser/jwks.json','https://signature-agent.test/~user/jwks.json'),('https://signature-agent.test/a%2fb','https://signature-agent.test/a%2Fb'),('https://%65xample.test/','https://example.test/'),('https://%45xample.TEST:443/','https://example.test/'),('https://a%2fb.test/','https://a%2Fb.test/'),('https://agent.example:0443/','https://agent.example/'),('https://agent.example:08443/x','https://agent.example:8443/x')]: self.assertEqual(normalize_url(raw)[0],result)
        for raw in ('https://agent.example:0/', 'https://agent.example:000/', 'https://agent.example:/'):
            with self.assertRaises(ValueError): normalize_url(raw)
        r = changed(); r['headers']['Signature-Agent'] = ['sig2="https://agent.test", a="https://AGENT.test:443/"']; self.assertTrue(findings(check(r,NOW),'signature-agent','warning'))
        r = changed(); r['headers']['Signature-Agent'] = ['sig2="https://%65xample.test/", a="https://example.test/"']; self.assertIn('duplicate normalized identifier', str(findings(check(r,NOW),'signature-agent','warning')))
        r['headers']['Signature-Agent'] = ['sig2="HTTPS://Signature-Agent.TEST:443/a/./b/../jwks.json?x=1"']
        out = check(r, NOW)
        self.assertIn('identifier query discarded', str(findings(out, 'signature-agent', 'warning')))
        self.assertIn('https://signature-agent.test/a/jwks.json', str(findings(out, 'signature-agent', 'info')))
    def test_post_multi_component_base_and_missing_header_errors(self):
        r = changed(); r.update(host='example.com', method='POST', path='/v1/items', query='q=a%20b'); r['headers'] = {'Content-Digest':['sha-256=:AVq9f1zFei3ZS3WQ8ErYCEJzkF7jPsXOvq5iJ2qX+GI=:'], 'Signature-Agent':['sig1="https://agent.example/jwks.json"'], 'Signature-Input':['sig1=("@method" "@authority" "@path" "@query-param";name="q" "content-digest" "signature-agent";key="sig1");created=1767225600;expires=1767229200;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";tag="web-bot-auth"'], 'Signature':['sig1=:AA==:']}
        out=check(r,NOW+1); self.assertEqual((out['signatures'][0]['byte_length'],out['signatures'][0]['sha256']),(461,'563d06b73062fad154bf5e3366bc96d8cf4b09d6b2d7fa46f8eff88fdca8daf3')); self.assertIn('"@query-param";name="q": a%20b',out['signatures'][0]['base'])
        self.assertIn('3599 seconds remaining', str(findings(out, 'time', 'info')))
        self.assertFalse(any(f['severity'] == 'error' for f in out['findings']))
        for old, new in [('"@method"', '"@method" "@method"'), ('"@method"', '"@unknown"')]:
            case = copy.deepcopy(r); case['headers']['Signature-Input'][0] = case['headers']['Signature-Input'][0].replace(old, new)
            self.assertTrue(findings(check(case, NOW), 'signature-base', 'error'))
        case = copy.deepcopy(r); case['query'] = 'q=with+plus+%7e%2f'
        self.assertIn('"@query-param";name="q": with%20plus%20%7E%2F', check(case, NOW + 1)['signatures'][0]['base'])
        case = copy.deepcopy(r); case['query'] = 'q=a*b%2Ac'
        self.assertIn('"@query-param";name="q": a*b*c', check(case, NOW + 1)['signatures'][0]['base'])
        case = copy.deepcopy(r); case['query'] = 'q=one&q=two'
        self.assertTrue(findings(check(case, NOW), 'signature-base', 'error'))
        for query in ('q=%ZZ', 'q=ok&other=%', 'q%ZZ=value'):
            case = copy.deepcopy(r); case['query'] = query
            self.assertTrue(findings(check(case, NOW), 'signature-base', 'error'))
        case = copy.deepcopy(r); case['expect_base_sha256'] = '0' * 64
        self.assertTrue(findings(check(case, NOW), 'signature-base', 'error'))
        # RFC 9421 section 2.2.1: @method keeps the case of the request method.
        for method in ('get', 'Post'):
            case = copy.deepcopy(r); case['method'] = method
            self.assertIn('"@method": ' + method + '\n', check(case, NOW + 1)['signatures'][0]['base'])
        del r['headers']['Content-Digest']; self.assertTrue(findings(check(r,NOW),'signature-base','error'))
    def test_covered_header_obs_fold_and_ascii_enforcement(self):
        r = changed()
        r['headers']['X-Test'] = ['Obsolete\r\n\tline folding.']
        r['headers']['Signature-Input'] = [r['headers']['Signature-Input'][0].replace('"@authority"', '"@authority" "x-test"')]
        out = check(r, NOW)
        self.assertFalse(any(f['severity'] == 'error' for f in out['findings']))
        self.assertIn('"x-test": Obsolete line folding.\n', out['signatures'][0]['base'])
        r_plain = copy.deepcopy(r)
        r_plain['headers']['X-Test'] = ['Obsolete line folding.']
        self.assertEqual(out['signatures'][0]['sha256'], check(r_plain, NOW)['signatures'][0]['sha256'])
        r_trimmed = copy.deepcopy(r)
        r_trimmed['headers']['X-Test'] = ['  Obsolete\r\n\tline folding.  ']
        self.assertEqual(check(r_trimmed, NOW)['signatures'][0]['sha256'], out['signatures'][0]['sha256'])
        r_prec = copy.deepcopy(r)
        r_prec['headers']['X-Test'] = ['foo \r\n bar']
        self.assertIn('"x-test": foo  bar\n', check(r_prec, NOW)['signatures'][0]['base'])
        r_consec = copy.deepcopy(r)
        r_consec['headers']['X-Test'] = ['a\r\n \r\n b']
        self.assertIn('"x-test": a  b\n', check(r_consec, NOW)['signatures'][0]['base'])
        for bad_value in ('café', 'Bad\r\nline', 'Bad\nline', 'Bad\x7fline'):
            case = copy.deepcopy(r)
            case['headers']['X-Test'] = [bad_value]
            bad_out = check(case, NOW)
            with self.subTest(bad_value=bad_value):
                self.assertTrue(findings(bad_out, 'signature-base', 'error'))
                self.assertEqual(bad_out['signatures'], [])
        uncovered = changed()
        uncovered['headers']['X-Note'] = ['café']
        self.assertFalse(any(f['severity'] == 'error' for f in check(uncovered, NOW)['findings']))
    def test_time_bounds_not_yet_valid_and_expired(self):
        self.assertTrue(findings(check(VALID, 1),'time','error')); self.assertTrue(findings(check(VALID, 5000000000),'time','error'))
        r = changed(); r['headers']['Signature-Input'][0] = r['headers']['Signature-Input'][0].replace('created=1735689600', 'created=200').replace('expires=4889289600', 'expires=100')
        out = check(r, 150)
        self.assertEqual({f['message'] for f in findings(out, 'time', 'error')}, {'expired', 'not yet valid'})
        self.assertFalse(findings(out, 'time', 'info'))
    def test_multiple_signatures_section_5_2_2(self):
        r=changed(); r['headers']['Signature-Input'][0] += ', sig3=("@authority" "signature";key="sig2" "signature-agent";key="sig3");created=1735689600;expires=4889289600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";tag="web-bot-auth"'; r['headers']['Signature'][0] += ', sig3=:AA==:'; r['headers']['Signature-Agent'][0] += ', sig3="https://other.test"'; self.assertTrue(findings(check(r,NOW),'profile','error'))
        r['headers']['Signature-Input'][0] = r['headers']['Signature-Input'][0].replace('"signature";key="sig2"', '"signature";key="sig2" "signature-input";key="sig2"')
        self.assertIn('missing inner covered component', str(findings(check(r, NOW), 'profile', 'error')))
        r['headers']['Signature-Input'][0] = r['headers']['Signature-Input'][0].replace('"signature-input";key="sig2"', '"signature-input";key="sig2" "signature-agent";key="sig2"')
        out = check(r,NOW)
        self.assertFalse(any(f['severity'] == 'error' for f in out['findings']))
        sig3 = next(s for s in out['signatures'] if s['label'] == 'sig3')
        self.assertEqual((sig3['byte_length'], sig3['sha256']), (801, '9399c11c17acab8536fab58f23e00b50875d3502b3de1208386b6957d6c5ebf5'))
        extra_agent = changed()
        extra_agent['headers']['Signature-Input'][0] = extra_agent['headers']['Signature-Input'][0].replace('"signature-agent";key="sig2"', '"signature-agent";key="sig2" "signature-agent";key="sig3"') + ', sig3=("@authority" "signature-agent";key="sig3");created=1735689600;expires=4889289600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";tag="web-bot-auth"'
        extra_agent['headers']['Signature'][0] += ', sig3=:AA==:'
        extra_agent['headers']['Signature-Agent'][0] += ', sig3="https://other.test"'
        out = check(extra_agent, NOW)
        self.assertFalse(any(f['severity'] == 'error' for f in out['findings']))
        sig2 = next(s for s in out['signatures'] if s['label'] == 'sig2')
        self.assertIn('"signature-agent";key="sig3": "https://other.test"\n', sig2['base'])
        standalone_extra = changed()
        standalone_extra['headers']['Signature-Input'][0] = standalone_extra['headers']['Signature-Input'][0].replace('"signature-agent";key="sig2"', '"signature-agent";key="sig2" "signature-agent";key="aux"')
        standalone_extra['headers']['Signature-Agent'][0] += ', aux="https://aux.test"'
        self.assertFalse(any(f['severity'] == 'error' for f in check(standalone_extra, NOW)['findings']))
        missing_own = changed()
        missing_own['headers']['Signature-Input'][0] = missing_own['headers']['Signature-Input'][0].replace('"signature-agent";key="sig2"', '"signature-agent";key="sig3"')
        missing_own['headers']['Signature-Agent'][0] += ', sig3="https://other.test"'
        self.assertIn(('sig2', 'missing valid covered agent for label'), [(f['label'], f['message']) for f in findings(check(missing_own, NOW), 'signature-agent', 'error')])
    def test_sf_parser_fail_closed_allowlist(self):
        for value in ['A=1','a="\\n"','a="\x01"','a=1,','a=("x"\t"y")','a=:abc:','a=1000000000000000']:
            with self.subTest(value=value), self.assertRaises(sf.ParseError): sf.parse_dictionary(value)
        self.assertEqual(sf.parse_dictionary('a=1, a=2').duplicates,['a'])
        self.assertEqual(sf.serialize(sf.parse_item('-0.500')), '-0.5')
        self.assertEqual(sf.serialize(sf.parse_item('1.000')), '1.0')
        for header, invalid in [('Signature-Input', 'sig2=1'), ('Signature-Input', 'sig2=(123)'), ('Signature', 'sig2=1'), ('Signature', 'sig2=:AA==:;p')]:
            for first in (True, False):
                r = changed(); valid = r['headers'][header][0]
                r['headers'][header] = [invalid + ', ' + valid if first else valid + ', ' + invalid]
                with self.subTest(header=header, invalid=invalid, first=first), self.assertRaises(InputError): check(r, NOW)
        for header in ('Signature-Input', 'Signature'):
            r = changed(); r['headers'][header].append(r['headers'][header][0])
            self.assertIn('duplicate', str(findings(check(r, NOW), 'profile', 'error')))
    def test_cli_samples_flags_and_exit_2_errors(self):
        def run(*args): return subprocess.run([sys.executable,'-B','-m','bot_signature_check',*args],capture_output=True,text=True)
        result = run('--now',str(NOW),'--json','--print-base','samples/valid.json')
        self.assertEqual(result.returncode,0); self.assertEqual(json.loads(result.stdout)['footer'], cli.FOOTER)
        self.assertIn('base', json.loads(result.stdout)['records'][0]['signatures'][0])
        for path, code in [('samples/valid.json', 0), ('samples/fail.json', 1)]:
            result = run('--now', str(NOW), '--print-base', path)
            self.assertEqual(result.returncode, code); self.assertEqual(result.stdout.splitlines()[-1], cli.FOOTER)
        self.assertEqual(run('samples/valid.json').returncode,2); self.assertEqual(run('--now',str(NOW)).returncode,2); self.assertEqual(run('--now',str(NOW),'missing.json').returncode,2)
        r=changed(); r['headers']['Signature-Input']=['a=1']; self.assertRaises(InputError,check,r,NOW)
        for payload in ('{invalid', '{"x": ' + ('9' * 5000) + '}', '{"x": 1e400}'):
            with patch('builtins.open', return_value=io.StringIO(payload)), patch('sys.stderr', new_callable=io.StringIO):
                self.assertEqual(cli.main(['--now', str(NOW), 'invalid.json']), 2)

    def test_prohibited_hmac_and_invalid_alg(self):
        for alg in ('alg="hmac-sha256"', 'alg="HMAC-SHA512"', 'alg="hmac"', 'alg=""', 'alg=123'):
            r = changed()
            r['headers']['Signature-Input'][0] = r['headers']['Signature-Input'][0].replace('alg="ed25519"', alg)
            out = check(r, NOW)
            with self.subTest(alg=alg):
                self.assertTrue(findings(out, 'profile', 'error'))
        other = changed()
        other['headers']['Signature-Input'][0] = other['headers']['Signature-Input'][0].replace('alg="ed25519"', 'alg="hmac-sha256"').replace('tag="web-bot-auth"', 'tag="other"')
        del other['headers']['Signature-Agent']
        self.assertFalse(any(f['severity'] == 'error' for f in check(other, NOW)['findings']))

    def test_duplicate_parameter_serialization_and_nonce_type(self):
        self.assertEqual(sf.serialize(sf.parse_item('1;p=1;q=9;p=2')), '1;p=2;q=9')
        r = changed()
        r['headers']['X-Dict'] = ['a=1;p=1;p=2']
        r['headers']['Signature-Input'][0] = r['headers']['Signature-Input'][0].replace('"@authority"', '"@authority" "x-dict";key="a"')
        out = check(r, NOW)
        self.assertFalse(any(f['severity'] == 'error' for f in out['findings']))
        self.assertIn('"x-dict";key="a": 1;p=2\n', out['signatures'][0]['base'])
        for bad_nonce in (';nonce=123', ';nonce', ';nonce=tok', ';nonce=:AA==:'):
            case = changed()
            updated = case['headers']['Signature-Input'][0].replace(
                ';nonce="n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA=="',
                bad_nonce,
            )
            self.assertNotEqual(updated, case['headers']['Signature-Input'][0])
            case['headers']['Signature-Input'][0] = updated
            bad_out = check(case, NOW)
            with self.subTest(bad_nonce=bad_nonce):
                self.assertIn('invalid nonce parameter', [f['message'] for f in findings(bad_out, 'profile', 'error')])

    def test_path_and_query_character_validation(self):
        for bad_path in ('/first\n"@method": DELETE', '/a\rb', '/a\x00b', '/a\x7fb', '/a b', '/café', '/a?b=1', '/a#frag'):
            r = changed()
            r['path'] = bad_path
            r['headers']['Signature-Input'][0] = r['headers']['Signature-Input'][0].replace('"@authority"', '"@authority" "@path"')
            with self.subTest(bad_path=bad_path), self.assertRaises(InputError):
                check(r, NOW)
        for bad_query in ('q=1\n"@method": DELETE', 'q=a\rb', 'q=a\x00b', 'q=a\x7fb', 'q=a b', 'q=café', 'q=1#frag'):
            r = changed()
            r['query'] = bad_query
            r['headers']['Signature-Input'][0] = r['headers']['Signature-Input'][0].replace('"@authority"', '"@authority" "@query"')
            with self.subTest(bad_query=bad_query), self.assertRaises(InputError):
                check(r, NOW)
        from bot_signature_check.base import build
        r = changed()
        r['path'] = '/first\n"@method": DELETE'
        inner = sf.parse_dictionary(r['headers']['Signature-Input'][0].replace('"@authority"', '"@authority" "@path"')).members['sig2']
        with self.assertRaises(ValueError):
            build(r, {k.lower(): ', '.join(v) for k, v in r['headers'].items()}, inner)

    def test_query_param_utf8_decoding_for_names_and_values(self):
        r = changed()
        r.update(host='example.com', method='GET', path='/v1/items', query='q=%FF')
        r['headers'] = {
            'Signature-Agent': ['sig1="https://agent.example/jwks.json"'],
            'Signature-Input': ['sig1=("@authority" "@query-param";name="q" "signature-agent";key="sig1");created=1767225600;expires=1767229200;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";tag="web-bot-auth"'],
            'Signature': ['sig1=:AA==:'],
        }
        out = check(r, NOW + 1)
        self.assertFalse(any(f['severity'] == 'error' for f in out['findings']))
        self.assertIn('"@query-param";name="q": %EF%BF%BD\n', out['signatures'][0]['base'])

        bad_name_query = copy.deepcopy(r)
        bad_name_query['query'] = '%FF=hello'
        bad_name_query['headers']['Signature-Input'] = [r['headers']['Signature-Input'][0].replace('name="q"', 'name="%EF%BF%BD"')]
        out_name = check(bad_name_query, NOW + 1)
        self.assertFalse(any(f['severity'] == 'error' for f in out_name['findings']))
        self.assertIn('"@query-param";name="%EF%BF%BD": hello\n', out_name['signatures'][0]['base'])

        dup_bad_names = copy.deepcopy(bad_name_query)
        dup_bad_names['query'] = '%FF=one&%FE=two'
        self.assertTrue(findings(check(dup_bad_names, NOW + 1), 'signature-base', 'error'))

        invalid_param_name = copy.deepcopy(r)
        invalid_param_name['query'] = '%FF=hello'
        invalid_param_name['headers']['Signature-Input'] = [r['headers']['Signature-Input'][0].replace('name="q"', 'name="%FF"')]
        self.assertTrue(findings(check(invalid_param_name, NOW + 1), 'signature-base', 'error'))
