import datetime,hashlib,hmac
from urllib.parse import quote
import pytest
from botocore.auth import verify_s3_presigned_url
from botocore.credentials import Credentials

AK='AKIAIOSFODNN7EXAMPLE';SECRET='wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'
HOST='examplebucket.s3.amazonaws.com';ENDPOINT='https://'+HOST
NOW=datetime.datetime(2013,5,24,0,10,tzinfo=datetime.timezone.utc)
FIXED=ENDPOINT+'/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404'

def check(url=FIXED,method='GET',headers=None,credentials=None,**kw):
    credentials=credentials or Credentials(AK,SECRET)
    opts=dict(endpoint=ENDPOINT,region='us-east-1',service='s3',now=NOW,credentials_provider=lambda key:credentials if key==AK else None);opts.update(kw)
    return verify_s3_presigned_url(url,method,headers or {'Host':HOST},**opts)

def signed(path='/test.txt',pairs=(),headers=None,token=None,expires='86400',method='GET'):
    headers=headers or {'host':[HOST]};signed_headers=';'.join(sorted(headers))
    fields=[('X-Amz-Algorithm','AWS4-HMAC-SHA256'),('X-Amz-Credential',AK+'/20130524/us-east-1/s3/aws4_request'),('X-Amz-Date','20130524T000000Z'),('X-Amz-Expires',expires),('X-Amz-SignedHeaders',signed_headers),*pairs]
    if token is not None:fields.append(('X-Amz-Security-Token',token))
    encoded=sorted((quote(k,safe='-_.~'),quote(v,safe='-_.~')) for k,v in fields)
    query='&'.join(k+'='+v for k,v in encoded)
    header_block=''.join(k+':'+','.join(' '.join(v.split()) for v in headers[k])+'\n' for k in sorted(headers))
    canonical='\n'.join([method,path,query,header_block,signed_headers,'UNSIGNED-PAYLOAD'])
    sts='\n'.join(['AWS4-HMAC-SHA256','20130524T000000Z','20130524/us-east-1/s3/aws4_request',hashlib.sha256(canonical.encode()).hexdigest()])
    key=('AWS4'+SECRET).encode()
    for part in ['20130524','us-east-1','s3','aws4_request']:key=hmac.new(key,part.encode(),hashlib.sha256).digest()
    sig=hmac.new(key,sts.encode(),hashlib.sha256).hexdigest()
    return ENDPOINT+path+'?'+query+'&X-Amz-Signature='+sig

def test_aws_documented_fixed_signature():
    assert check().allowed
    assert signed()==FIXED.replace('X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host','X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host')

@pytest.mark.parametrize('path',['/bucket//key','/bucket/./key','/bucket/a%2Fb','/bucket/a%252Fb','/bucket/../key'])
def test_raw_s3_path_is_signed_verbatim(path):
    url=signed(path);assert check(url).allowed
    assert not check(url.replace(path,path+'x',1)).allowed

def test_repeated_query_values_and_order():
    url=signed(pairs=[('q','two'),('q','one'),('plus','+'),('space',' ')])
    assert check(url).allowed
    assert not check(url.replace('q=two','q=three')).allowed

@pytest.mark.parametrize('key',['X-Amz-Date','x-amz-date','X-Amz-%44ate'])
def test_duplicate_and_confused_controls(key):assert not check(FIXED+'&'+key+'=20130524T000000Z').allowed

@pytest.mark.parametrize('bad',['%','%0','%zz'])
def test_bad_escape(bad):assert not check(FIXED.replace('/test.txt','/te'+bad+'st.txt')).allowed

@pytest.mark.parametrize('char',['\r','\n','\t'])
def test_raw_path_control_must_not_disappear(char):assert not check(FIXED.replace('/test.txt','/te'+char+'st.txt')).allowed

@pytest.mark.parametrize('char',['\r','\n','\t'])
def test_raw_control_name_must_not_be_silently_repaired(char):assert not check(FIXED.replace('X-Amz-Date','X-Amz-Da'+char+'te')).allowed

def test_leading_control_must_not_be_silently_removed():assert not check('\x00 '+FIXED).allowed

def test_method_tamper():assert not check(method='PUT').allowed

def test_host_and_scope():
    assert not check(headers={'Host':'elsewhere.invalid'}).allowed
    assert not check(region='eu-west-1').allowed
    assert not check(service='ec2').allowed
    assert not check(headers=[('Host',HOST),('Host',HOST)]).allowed
    assert not check(headers=[('Host',HOST),('Authorization','anything')]).allowed

def test_multiple_signed_header_values():
    url=signed(headers={'host':[HOST],'x-amz-meta-note':[' a   b ','c']})
    assert check(url,headers=[('Host',HOST),('X-Amz-Meta-Note',' a   b '),('X-Amz-Meta-Note','c')]).allowed
    assert not check(url,headers={'Host':HOST,'X-Amz-Meta-Note':'a b'}).allowed

def test_temporary_credentials_and_no_secret_in_errors():
    token='generated-token+unicode-测试';creds=Credentials(AK,SECRET,token);url=signed(token=token)
    assert check(url,credentials=creds).allowed
    rejected=check(url.replace(quote(token,safe='-_.~'),'incorrect'),credentials=creds)
    assert not rejected.allowed and SECRET not in repr(rejected) and token not in repr(rejected)
    assert not check(url).allowed
    assert not check(credentials=creds).allowed

def test_time_boundaries_and_payload_disclosure():
    expires=datetime.datetime(2013,5,25,tzinfo=datetime.timezone.utc)
    assert not check(now=expires).allowed
    assert check(now=expires-datetime.timedelta(microseconds=1)).allowed
    start=datetime.datetime(2013,5,24,tzinfo=datetime.timezone.utc)
    assert not check(now=start-datetime.timedelta(seconds=1),max_clock_skew=0).allowed
    assert check(now=start-datetime.timedelta(seconds=1),max_clock_skew=1).allowed
    assert not check(signed(expires='604801')).allowed
    assert 'body' in check().message and 'not' in check().message
