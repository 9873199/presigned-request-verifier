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


import sys
mode=sys.argv[1]
if mode=="valid":
    positive=check().allowed
    changed=check(method="PUT").allowed
    print("AWS documented fixed vector accepted:",positive,flush=True)
    print("Changed HTTP method rejected:",not changed,flush=True)
    print("No cloud requests were made",flush=True)
    raise SystemExit(0 if positive and not changed else 1)
mutations=[("LF in original path",FIXED.replace("/test.txt","/te\nst.txt")),("TAB in control parameter",FIXED.replace("X-Amz-Date","X-Amz-Da\tte"))]
failed=False
for label,url in mutations:
    result=check(url)
    print(label+": expected rejection; actual allowed =",result.allowed,flush=True)
    failed=failed or result.allowed
print("Original URL preservation:","FAILED" if failed else "PASS",flush=True)
raise SystemExit(1 if failed else 0)
