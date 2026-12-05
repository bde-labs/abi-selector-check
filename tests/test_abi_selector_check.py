import contextlib
import io
import json
import unittest

from abi_selector_check.core import InputError, evaluate
from abi_selector_check.keccak import keccak256
from abi_selector_check.__main__ import main, parse_json_bytes


def item(name, types=(), kind='function', **extra):
    return dict(type=kind, name=name, inputs=[{'type': t} if isinstance(t, str) else t for t in types], **extra)


def run(args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(args)
    return code, out.getvalue(), err.getvalue()


class Checks(unittest.TestCase):
    def test_keccak_empty_and_two_blocks(self):
        self.assertEqual(keccak256(b'').hex(), 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470')
        self.assertEqual(keccak256(b'a'*200).hex(), '96ea54061def936c4be90b518992fdc6f12f535068a256229aca54267b4d084d')

    def test_abi_document_vectors(self):
        for name, types, selector in [('baz',['uint32','bool'],'cdcd77c0'),('bar',['bytes3[2]'],'fce353f6'),('sam',['bytes','bool','uint256[]'],'a5643bf2'),('f',['uint256','uint32[]','bytes10','bytes'],'8be65246')]:
            self.assertEqual(evaluate([item(name,types)])[1][0][2], '0x'+selector)

    def test_well_known_selectors(self):
        for name, types, selector in [('transfer',['address','uint256'],'a9059cbb'),('approve',['address','uint256'],'095ea7b3'),('balanceOf',['address'],'70a08231'),('supportsInterface',['bytes4'],'01ffc9a7'),('owner',[],'8da5cb5b'),('upgradeTo',['address'],'3659cfe6'),('upgradeToAndCall',['address','bytes'],'4f1ef286'),('admin',[],'f851a440'),('implementation',[],'5c60da1b'),('changeAdmin',['address'],'8f283970')]:
            self.assertEqual(evaluate([item(name, types)])[1][0][2], '0x'+selector)

    def test_tuple_expansion(self):
        for name, components, rest, expected in [('f',['uint256','uint256'],['address'],('f((uint256,uint256)[],address)','0x8c18069b')),('swap',['address','address','uint24'],['uint256'],('swap((address,address,uint24),uint256)','0xb757bb52'))]:
            t = {'type':'tuple[]' if name == 'f' else 'tuple', 'components':[{'type':x} for x in components]}
            self.assertEqual(evaluate([item(name,[t]+rest)])[1][0][1:], expected)

    def test_event_topics(self):
        for name, types, expected in [('Transfer',['address','address','uint256'],'ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'),('TransferSingle',['address','address','address','uint256','uint256'],'c3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62'),('TransferBatch',['address','address','address','uint256[]','uint256[]'],'4a39dc06d4c0dbc64b70af90fd698a233a518aa5d07e595d983b8c0526c8f7fb')]:
            self.assertEqual(evaluate([item(name,types,'event')])[1][0][2], '0x'+expected)
            if name == 'Transfer':
                self.assertEqual(evaluate([item(name,[{'type':x,'indexed':True} for x in types],'event')])[1][0][2], '0x'+expected)

    def test_uint_noncanonical(self):
        self.assertEqual(evaluate([item('transfer',['address','uint'])]), ([('noncanonical-type','warning','transfer input 2: uint is hashed as uint256')],[('function','transfer(address,uint256)','0xa9059cbb')]))

    def test_int_fixed_ufixed_noncanonical(self):
        findings, rows = evaluate([item('g',['int','fixed','ufixed[]'])])
        self.assertEqual([x[2] for x in findings], ['g input 1: int is hashed as int256','g input 2: fixed is hashed as fixed128x18','g input 3: ufixed is hashed as ufixed128x18'])
        self.assertEqual(rows[0][1], 'g(int256,fixed128x18,ufixed128x18[])')

    def test_bad_types(self):
        for typ in ['uint7','uint264','bytes0','bytes33','fixed128x0','uint08','ufixed8x81']:
            self.assertEqual(evaluate([item('h',[typ])]), ([('bad-type','error',f'h input 1: type {typ} does not exist')],[]))

    def test_bad_grammar_type_is_quoted(self):
        for typ in ['uint\n256','X'*50]:
            shown = json.dumps(typ[:40]+('...' if len(typ)>40 else ''))
            self.assertEqual(evaluate([item('h',[typ])])[0][0][2], f'h input 1: type {shown} does not exist')

    def test_tuple_without_components(self):
        for typ, extra in [('tuple',{}),('tuple[2]',{'components':[]})]:
            self.assertEqual(evaluate([item('h',[dict(type=typ,**extra)])])[0][0][2], f'h input 1: type {typ} has no components')

    def test_nested_place(self):
        t = {'type':'tuple','components':[{'type':'bool'},{'type':'tuple','components':[{'type':'uint'}]}]}
        self.assertEqual(evaluate([item('h',[t])])[0][0][2], 'h input 1.2.1: uint is hashed as uint256')

    def test_function_type_and_zero_array(self):
        findings, rows = evaluate([item('h',['function','uint256[0]'])])
        self.assertEqual(findings, [])
        self.assertEqual(rows[0][1], 'h(function,uint256[0])')

    def test_stated_mismatch_uint_spelling(self):
        findings, _ = evaluate({'abi':[item('transfer',['address','uint'])], 'stated':{'transfer':'0x6cb927d8'}})
        self.assertEqual(findings[1], ('selector-mismatch','error','function transfer(address,uint256): stated 0x6cb927d8, computed 0xa9059cbb'))

    def test_stated_sha3_hint(self):
        for name, types, value in [('transfer',['address','uint256'],'4b40e901'),('baz',['uint32','bool'],'af54f249'),('bar',['bytes3[2]'],'0f89aa98'),('sam',['bytes','bool','uint256[]'],'cf3d9ff5'),('f',['uint256','uint32[]','bytes10','bytes'],'41cc7909')]:
            findings, _ = evaluate({'abi':[item(name,types)],'stated':{name:'0x'+value.upper()}})
            self.assertEqual(len(findings),1)
            self.assertTrue(findings[0][2].endswith('(this is the NIST SHA3-256 value, not Keccak-256)'))

    def test_stated_event_mismatch(self):
        self.assertEqual(evaluate({'abi':[item('E',kind='event')], 'stated':{'E':'0x'+'0'*64}})[0][0][:2], ('event-topic-mismatch','error'))

    def test_stated_match_is_clean(self):
        self.assertEqual(evaluate({'abi':[item('owner')], 'stated':{'owner()':'0x8DA5CB5B'}})[0], [])

    def test_stated_input_errors(self):
        documents = [ {'abi':[item('owner')], 'stated':{'nobody':'0x12345678'}}, {'abi':[item('transfer',['address','uint'])], 'stated':{'transfer(address,uint)':'0x12345678'}}, {'abi':[item('f',['uint256']),item('f',['bool'])], 'stated':{'f':'0x12345678'}}, *[{'abi':[item('owner')], 'stated':{'owner':v}} for v in ['0x8da5cb5','0x8da5cb5g',5]], {'abi':[item('E',kind='event',anonymous=True)], 'stated':{'E':'0x'+'0'*64}}, {'abi':[item('h',['uint7'])], 'stated':{'h':'zz'}} ]
        for doc in documents:
            with self.subTest(doc=doc), self.assertRaises(InputError): evaluate(doc)

    def test_stated_bad_type_item_skipped(self):
        self.assertEqual(evaluate({'abi':[item('h',['uint7'])], 'stated':{'h':'0x12345678'}})[0], [('bad-type','error','h input 1: type uint7 does not exist')])

    def test_two_functions(self):
        f, _ = evaluate([item('collate_propagate_storage',['bytes16']),item('burn',['uint256'])])
        self.assertEqual(f, [('selector-collision','error','0x42966c68 is shared by function burn(uint256), function collate_propagate_storage(bytes16)')])
        self.assertEqual(evaluate([item('gsf'),item('tgeo')])[0][0][2], '0x67e43e43 is shared by function gsf(), function tgeo()')

    def test_function_and_error_is_warning(self):
        self.assertEqual(evaluate([item('gsf'),item('tgeo',kind='error')])[0], [('selector-collision','warning','0x67e43e43 is shared by error tgeo(), function gsf()')])

    def test_two_errors(self):
        self.assertEqual(evaluate([item('gsf',kind='error'),item('tgeo',kind='error')])[0][0][1], 'error')

    def test_identical_items_merged(self):
        self.assertEqual(len(evaluate([item('Bad',kind='error')]*2+[item('owner')]*2)[1]), 2)
        self.assertEqual(evaluate([item('Bad',kind='error')]*2+[item('owner')]*2)[0], [])
        ev = item('Transfer', [{'type': 'address', 'indexed': True}, {'type': 'uint256'}], 'event')
        self.assertEqual(len(evaluate([ev, ev])[1]), 1)

    def test_event_metadata_differences_preserved(self):
        plain = item('E', ['uint256'] * 4, 'event')
        four_indexed = item('E', [{'type': 'uint256', 'indexed': True} for _ in range(4)], 'event')
        findings, rows = evaluate([plain, four_indexed])
        self.assertEqual(findings, [('too-many-indexed', 'warning', 'event E(uint256,uint256,uint256,uint256) has 4 indexed inputs; the limit is 3')])
        self.assertEqual(len(rows), 2)

        non_anon = item('E', ['bytes32'], 'event', anonymous=False)
        anon = item('E', ['bytes32'], 'event', anonymous=True)
        findings2, rows2 = evaluate([non_anon, anon])
        self.assertEqual(findings2, [('anonymous', 'info', 'event E(bytes32) is anonymous and has no topic0')])
        self.assertEqual([r[2] for r in rows2], [rows2[0][2], '-'])
        self.assertTrue(rows2[0][2].startswith('0x'))
        findings3, rows3 = evaluate([anon, non_anon])
        self.assertEqual(findings3, [('anonymous', 'info', 'event E(bytes32) is anonymous and has no topic0')])
        self.assertEqual(rows3[0][2], '-')
        self.assertTrue(rows3[1][2].startswith('0x'))

        topic_e4 = '0x' + keccak256(b'E(uint256,uint256,uint256,uint256)').hex()
        f_idx_ok, _ = evaluate({'abi': [plain, four_indexed], 'stated': {'E': topic_e4}})
        self.assertEqual([f[0] for f in f_idx_ok], ['too-many-indexed'])
        f_idx_bad, _ = evaluate({'abi': [plain, four_indexed], 'stated': {'E(uint256,uint256,uint256,uint256)': '0x' + '0' * 64}})
        self.assertEqual([f[0] for f in f_idx_bad], ['event-topic-mismatch', 'too-many-indexed'])

        topic_b32 = '0x' + keccak256(b'E(bytes32)').hex()
        f_anon_ok, _ = evaluate({'abi': [anon, non_anon], 'stated': {'E': topic_b32}})
        self.assertEqual(f_anon_ok, [('anonymous', 'info', 'event E(bytes32) is anonymous and has no topic0')])
        f_anon_bad, _ = evaluate({'abi': [anon, non_anon], 'stated': {'E(bytes32)': '0x' + '0' * 64}})
        self.assertEqual([f[0] for f in f_anon_bad], ['event-topic-mismatch', 'anonymous'])

        anon_idx = item('E', [{'type': 'bytes32', 'indexed': True}], 'event', anonymous=True)
        with self.assertRaises(InputError):
            evaluate({'abi': [anon, anon_idx], 'stated': {'E': topic_b32}})
        with self.assertRaises(InputError):
            evaluate({'abi': [non_anon, item('E', ['uint256'], 'event')], 'stated': {'E': topic_b32}})

    def test_reserved_stated(self):
        findings, _ = evaluate({'abi':[item('Unauthorized',['address'],'error')], 'stated':{'Unauthorized':'0xffffffff'}})
        self.assertEqual([f[0] for f in findings], ['selector-mismatch','reserved-selector'])
        self.assertEqual(findings[1][2], 'error Unauthorized(address): stated selector 0xffffffff is reserved')

    def test_builtin_clash(self):
        findings, _ = evaluate([item('Error',['string'],'error'),item('Panic',['uint256'],'error')])
        self.assertEqual(findings, [('builtin-clash','error','error Error(string): selector 0x08c379a0 is the built-in Error(string)'),('builtin-clash','error','error Panic(uint256): selector 0x4e487b71 is the built-in Panic(uint256)')])

    def test_proxy_clash_and_shadowed(self):
        findings, _ = evaluate([item('burn',['uint256']),item('owner')],[item('collate_propagate_storage',['bytes16']),item('owner')])
        self.assertEqual(findings, [('proxy-clash','error','function burn(uint256) (0x42966c68) clashes with implementation function collate_propagate_storage(bytes16)'),('shadowed','info','function owner() (0x8da5cb5b) is also in the implementation')])

    def test_anonymous(self):
        self.assertEqual(evaluate([item('Raw',['bytes32'],'event',anonymous=True)]), ([('anonymous','info','event Raw(bytes32) is anonymous and has no topic0')],[('event','Raw(bytes32)','-')]))

    def test_too_many_indexed(self):
        indexed = [{'type':'uint256','indexed':True} for _ in range(4)]
        self.assertEqual(evaluate([item('Log4',indexed,'event')])[0], [('too-many-indexed','warning','event Log4(uint256,uint256,uint256,uint256) has 4 indexed inputs; the limit is 3')])
        self.assertEqual(len(evaluate([item('A4',indexed,'event',anonymous=True)])[0]),1)
        self.assertEqual(evaluate([item('A5',indexed+[{'type':'bool','indexed':True}],'event',anonymous=True)])[0][1][2], 'event A5(uint256,uint256,uint256,uint256,bool) has 5 indexed inputs; the limit is 4')

    def test_structure_errors(self):
        nested = {'type':'uint256'}
        for _ in range(9): nested = {'type':'tuple','components':[nested]}
        bad = [{'abi':[], 'bytecode':''},{'stated':{}},{'abi':{}},'x',[1],[dict(type='function',name='f',extra=1)],[{}],[{'type':'method'}],[item('1f')],[{'type':'constructor','name':'x'}],[{'type':'constructor','outputs':[]}],[{'type':'receive','inputs':[]}],[item('f',anonymous=True)],[item('E',kind='event',anonymous='yes')],[item('f',stateMutability='constant')],[dict(type='function',name='f',inputs=['uint256'])], *[[item('f',[p])] for p in [{'type':'uint256','extra':1},{'name':'x'},{'type':'uint256','indexed':True},{'type':'uint256','components':[]},{'type':'Tuple','components':[]},{'type':'tuple','components':'x'},nested,{'type':'uint256','name':1}]], [item('E',[{'type':'tuple','components':[{'type':'uint256','indexed':True}]}],'event')],[item('f',outputs=['x'])]]
        for doc in bad:
            with self.subTest(doc=doc), self.assertRaises(InputError): evaluate(doc)

    def test_reader_errors(self):
        for raw in [b'[1,]',b'{"a":1,"a":2}',b'[NaN]',b'[Infinity]',b'\xff\xfe',b'['*100000,b' '*((1<<20)+2)]:
            with self.subTest(raw=raw[:20]), self.assertRaises(InputError): parse_json_bytes(raw)
        self.assertEqual(parse_json_bytes(b' '*((1<<20)-2)+b'[]'), [])

    def test_samples(self):
        for args, code, expected in SAMPLE_OUTPUTS:
            self.assertEqual(run(args), (code, expected, ''))

    def test_json_output(self):
        self.assertEqual(run(['--json','samples/uint-spelling.json']), (1, JSON_OUTPUT, ''))

    def test_exit2_missing_file(self):
        for args in [['samples/missing.json'],['--json','samples/missing.json']]:
            self.assertEqual(run(args), (2,'','samples/missing.json: input error: cannot read file (FileNotFoundError)\n'))

    def test_impl_validated_first(self):
        self.assertEqual(run(['--impl','samples/missing-impl.json','samples/missing.json']), (2,'','samples/missing-impl.json: input error: cannot read file (FileNotFoundError)\n'))


SAMPLE_OUTPUTS = [
    (['samples/token-clean.json'], 0, 'file\tkind\tsignature\tselector\nsamples/token-clean.json\tfunction\ttransfer(address,uint256)\t0xa9059cbb\nsamples/token-clean.json\tfunction\tapprove(address,uint256)\t0x095ea7b3\nsamples/token-clean.json\tfunction\tbalanceOf(address)\t0x70a08231\nsamples/token-clean.json\tevent\tTransfer(address,address,uint256)\t0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef\nsamples/token-clean.json\terror\tInsufficientBalance(uint256,uint256)\t0xcf479181\n'),
    (['samples/uint-spelling.json'], 1, 'samples/uint-spelling.json noncanonical-type warning: transfer input 2: uint is hashed as uint256\nsamples/uint-spelling.json selector-mismatch error: function transfer(address,uint256): stated 0x6cb927d8, computed 0xa9059cbb\nfile\tkind\tsignature\tselector\nsamples/uint-spelling.json\tfunction\ttransfer(address,uint256)\t0xa9059cbb\n'),
    (['samples/sha3-mistake.json'], 1, 'samples/sha3-mistake.json selector-mismatch error: function transfer(address,uint256): stated 0x4b40e901, computed 0xa9059cbb (this is the NIST SHA3-256 value, not Keccak-256)\nsamples/sha3-mistake.json event-topic-mismatch error: event Transfer(address,address,uint256): stated 0x0000000000000000000000000000000000000000000000000000000000000000, computed 0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef\nfile\tkind\tsignature\tselector\nsamples/sha3-mistake.json\tfunction\ttransfer(address,uint256)\t0xa9059cbb\nsamples/sha3-mistake.json\tevent\tTransfer(address,address,uint256)\t0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef\n'),
    (['samples/collisions.json'], 1, 'samples/collisions.json selector-mismatch error: error Unauthorized(address): stated 0xffffffff, computed 0x8e4a23d6\nsamples/collisions.json selector-collision error: 0x42966c68 is shared by function burn(uint256), function collate_propagate_storage(bytes16)\nsamples/collisions.json selector-collision warning: 0x67e43e43 is shared by error tgeo(), function gsf()\nsamples/collisions.json reserved-selector error: error Unauthorized(address): stated selector 0xffffffff is reserved\nsamples/collisions.json builtin-clash error: error Error(string): selector 0x08c379a0 is the built-in Error(string)\nfile\tkind\tsignature\tselector\nsamples/collisions.json\tfunction\tburn(uint256)\t0x42966c68\nsamples/collisions.json\tfunction\tcollate_propagate_storage(bytes16)\t0x42966c68\nsamples/collisions.json\tfunction\tgsf()\t0x67e43e43\nsamples/collisions.json\terror\ttgeo()\t0x67e43e43\nsamples/collisions.json\terror\tError(string)\t0x08c379a0\nsamples/collisions.json\terror\tUnauthorized(address)\t0x8e4a23d6\n'),
    (['samples/types-and-events.json'], 1, 'samples/types-and-events.json bad-type error: odd input 1: type uint7 does not exist\nsamples/types-and-events.json bad-type error: wide input 1: type bytes33 does not exist\nsamples/types-and-events.json bad-type error: loose input 1: type tuple has no components\nsamples/types-and-events.json too-many-indexed warning: event Log4(uint256,uint256,uint256,uint256) has 4 indexed inputs; the limit is 3\nsamples/types-and-events.json anonymous info: event Raw(bytes32) is anonymous and has no topic0\nfile\tkind\tsignature\tselector\nsamples/types-and-events.json\tfunction\tf((uint256,uint256)[],address)\t0x8c18069b\nsamples/types-and-events.json\tfunction\tswap((address,address,uint24),uint256)\t0xb757bb52\nsamples/types-and-events.json\tevent\tLog4(uint256,uint256,uint256,uint256)\t0x75e7d95cd72588af49ce2e4b7f004bce916d422999adf262a640e4239aab00c7\nsamples/types-and-events.json\tevent\tRaw(bytes32)\t-\n'),
    (['--impl', 'samples/impl.json', 'samples/proxy.json'], 1, 'samples/proxy.json proxy-clash error: function burn(uint256) (0x42966c68) clashes with implementation function collate_propagate_storage(bytes16)\nsamples/proxy.json shadowed info: function owner() (0x8da5cb5b) is also in the implementation\nfile\tkind\tsignature\tselector\nsamples/proxy.json\tfunction\tupgradeToAndCall(address,bytes)\t0x4f1ef286\nsamples/proxy.json\tfunction\tadmin()\t0xf851a440\nsamples/proxy.json\tfunction\tburn(uint256)\t0x42966c68\nsamples/proxy.json\tfunction\towner()\t0x8da5cb5b\nsamples/impl.json\tfunction\tcollate_propagate_storage(bytes16)\t0x42966c68\nsamples/impl.json\tfunction\towner()\t0x8da5cb5b\nsamples/impl.json\tfunction\ttransfer(address,uint256)\t0xa9059cbb\n'),
]
JSON_OUTPUT = '{\n  "exit": 1,\n  "files": [\n    {\n      "file": "samples/uint-spelling.json",\n      "findings": [\n        {\n          "check": "noncanonical-type",\n          "message": "transfer input 2: uint is hashed as uint256",\n          "severity": "warning"\n        },\n        {\n          "check": "selector-mismatch",\n          "message": "function transfer(address,uint256): stated 0x6cb927d8, computed 0xa9059cbb",\n          "severity": "error"\n        }\n      ],\n      "rows": [\n        {\n          "kind": "function",\n          "selector": "0xa9059cbb",\n          "signature": "transfer(address,uint256)"\n        }\n      ]\n    }\n  ]\n}\n'
