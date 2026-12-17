#!/usr/bin/env python3

# Generates the ETSI GS NFV-SOL 004 V3.3.1 VNF package examples (sol004-*), including the
# digests in the manifests and the CMS signatures and X.509 certificates (with a throwaway
# self-signed key). Requires openssl.

import hashlib
import os
import shutil
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))

META = '''TOSCA-Meta-File-Version: 1.0
CSAR-Version: 1.1
Created-By: Puccini
Entry-Definitions: Definitions/vnfd.yaml
'''

VNFD = '''tosca_definitions_version: tosca_simple_yaml_1_3

description: VNF package according to ETSI GS NFV-SOL 004

node_types:

  # Minimal version of the ETSI GS NFV-SOL 001 VNF node type
  tosca.nodes.nfv.VNF:
    derived_from: tosca:Root
    properties:
      descriptor_id:
        type: string
      descriptor_version:
        type: string
      provider:
        type: string
      product_name:
        type: string
      software_version:
        type: string
      vnfm_info:
        type: list
        entry_schema: string

  Example.VNF:
    derived_from: tosca.nodes.nfv.VNF
    artifacts:
      image:
        type: tosca:Deployment.Image
        file: ../Files/image.tar
      install:
        type: tosca:Implementation
        file: ../Files/scripts/install.sh

topology_template:

  node_templates:

    vnf:
      type: Example.VNF
      properties:
        descriptor_id: 2116fd24-83f2-416b-bf3c-ca1964793aca
        descriptor_version: '1.0'
        provider: Example
        product_name: Example VNF
        software_version: 1.0.0
        vnfm_info: [ 'etsivnfm:v3.3.1', '0:example-vnfm' ]
'''

METADATA = '''metadata:
vnfd_id: 2116fd24-83f2-416b-bf3c-ca1964793aca
vnf_provider_id: Example
vnf_product_name: Example VNF
vnf_release_date_time: 2020-08-01T10:00:00+03:00
vnf_software_version: 1.0.0
vnf_package_version: 1.0
compatible_specification_versions: 2.7.1, 3.3.1
vnfm_info: etsivnfm:v3.3.1, 0:example-vnfm
'''

CHANGE_LOG = '''Example VNF package change history

1.0 (2020-08-01)
- First release
'''


def write(root, path, content):
    path = os.path.join(root, path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w') as f:
        f.write(content)


def openssl(*args):
    subprocess.run(('openssl',) + args, check=True, capture_output=True)


def sign(keys, path, out, certs=True, pem=True):
    args = ['cms', '-sign', '-binary', '-in', path, '-signer', keys + '/cert.pem', '-inkey', keys + '/key.pem',
            '-outform', 'PEM' if pem else 'DER', '-out', out]
    if not certs:
        args.append('-nocerts')
    openssl(*args)


def digest(root, path, algorithm='SHA-256'):
    with open(os.path.join(root, path), 'rb') as f:
        h = hashlib.sha512() if algorithm.lower() == 'sha-512' else hashlib.sha256()
        h.update(f.read())
        return h.hexdigest()


def files(root, manifest):
    result = []
    for d, _, names in os.walk(root):
        for name in names:
            path = os.path.relpath(os.path.join(d, name), root)
            if path != manifest:
                result.append(path)
    return sorted(result)


def blocks(root, manifest, overrides={}, skip=()):
    lines = []
    for path in files(root, manifest):
        if path in skip:
            continue
        algorithm, hash_ = overrides.get(path, ('SHA-256', None))
        lines.append('Source: %s' % path)
        if algorithm is not None:
            lines.append('Algorithm: %s' % algorithm)
        if hash_ != '':
            lines.append('Hash: %s' % (hash_ or digest(root, path, algorithm or 'SHA-256')))
        lines.append('')
    return '\n'.join(lines)


def base(root, meta_extra):
    if os.path.exists(root):
        shutil.rmtree(root)
    write(root, 'TOSCA-Metadata/TOSCA.meta', META + meta_extra)
    write(root, 'Definitions/vnfd.yaml', VNFD)
    write(root, 'Files/image.tar', 'image\n')
    write(root, 'Files/scripts/install.sh', '#!/bin/sh\necho install\n')
    write(root, 'Files/ChangeLog.txt', CHANGE_LOG)
    write(root, 'Files/Licenses/LICENSE.txt', 'Example license term for the whole VNF\n')
    write(root, 'Files/Tests/README.txt', 'Example VNF tests\n')
    write(root, 'Files/onap/ves.yaml', 'event: example\n')


def valid(keys):
    root = os.path.join(HERE, 'sol004-valid')
    base(root, '''ETSI-Entry-Manifest: vnfd.mf
ETSI-Entry-Change-Log: Files/ChangeLog.txt
ETSI-Entry-Licenses: Files/Licenses
ETSI-Entry-Tests: Files/Tests
ETSI-Entry-Certificate: Files/Certificates/vnfd.cert
''')
    os.makedirs(os.path.join(root, 'Files/Certificates'))
    shutil.copy(keys + '/cert.pem', os.path.join(root, 'Files/Certificates/vnfd.cert'))
    # Certificate in the signature container (alternative 1b)
    sign(keys, os.path.join(root, 'Files/image.tar'), os.path.join(root, 'Files/image.tar.sig.cms'))
    # Sibling certificate file (alternative 1a)
    sign(keys, os.path.join(root, 'Files/scripts/install.sh'), os.path.join(root, 'Files/scripts/install.sh.sig.cms'), certs=False)
    shutil.copy(keys + '/cert.pem', os.path.join(root, 'Files/scripts/install.sh.cert'))

    manifest = METADATA + '\n' + blocks(root, 'vnfd.mf') + '''non_mano_artifact_sets:
onap_ves_events:
Source: Files/onap/ves.yaml
'''
    write(root, 'vnfd.mf', manifest)
    signature = os.path.join(tempfile.mkdtemp(), 'vnfd.mf.cms')
    sign(keys, os.path.join(root, 'vnfd.mf'), signature)
    with open(signature) as f:
        write(root, 'vnfd.mf', manifest + f.read())


def problems():
    root = os.path.join(HERE, 'sol004-problems')
    base(root, '''ETSI-Entry-Manifest: vnfd.mf
Entry-Manifest: VNFD.mf
ETSI-Entry-Change-Log: Files/ChangeLog.txt
ETSI-Entry-Tests: Files/Testing
''')
    write(root, 'Files/ChangeLog.txt', CHANGE_LOG.replace('1.0 (', '0.9 ('))
    write(root, 'README.txt', 'Example VNF\n')
    write(root, 'Files/extra.txt', 'not in manifest\n')

    metadata = METADATA \
        .replace('vnfd_id: 2116fd24-83f2-416b-bf3c-ca1964793aca', 'vnfd_id: 00000000-0000-0000-0000-000000000000') \
        .replace('vnf_release_date_time: 2020-08-01T10:00:00+03:00', 'vnf_release_date_time: 2020-08-01 10:00') \
        .replace('compatible_specification_versions: 2.7.1, 3.3.1', 'compatible_specification_versions: 3.3') \
        .replace('vnfm_info: etsivnfm:v3.3.1, 0:example-vnfm\n', 'vnf_product_name: Example VNF\nvnf_vendor: Example\n')
    manifest = metadata + '\n' + blocks(root, 'vnfd.mf', overrides={
        'Files/image.tar': ('SHA-256', '0' * 64),
        'Definitions/vnfd.yaml': ('MD5', 'd41d8cd98f00b204e9800998ecf8427e'),
        'Files/ChangeLog.txt': ('SHA-256', ''),
    }, skip=('Files/extra.txt',)) + '''Source: Files/missing.txt
Algorithm: SHA-256
Hash: %s

non_mano_artifact_sets:
ONAP.Events:
Source: README.txt
''' % ('0' * 64)
    write(root, 'vnfd.mf', manifest)


def signatures(keys):
    root = os.path.join(HERE, 'sol004-signatures')
    base(root, '''ETSI-Entry-Manifest: vnfd.mf
ETSI-Entry-Change-Log: Files/ChangeLog.txt
ETSI-Entry-Licenses: Files/Licenses
''')
    # No certificate anywhere
    sign(keys, os.path.join(root, 'Files/image.tar'), os.path.join(root, 'Files/image.tar.sig.cms'), certs=False)
    # The other naming scheme (original extension omitted)
    sign(keys, os.path.join(root, 'Files/scripts/install.sh'), os.path.join(root, 'Files/scripts/install.sig.p7b'), pem=False)

    manifest = METADATA + '\n' + blocks(root, 'vnfd.mf') + '''-----BEGIN CMS-----
aGVsbG8=
-----END CMS-----
'''
    write(root, 'vnfd.mf', manifest)

    root = os.path.join(HERE, 'sol004-signature-format')
    base(root, '''ETSI-Entry-Manifest: vnfd.mf
ETSI-Entry-Change-Log: Files/ChangeLog.txt
ETSI-Entry-Licenses: Files/Licenses
''')
    sign(keys, os.path.join(root, 'Files/image.tar'), os.path.join(root, 'Files/image.tar.sig.cms'))
    sign(keys, os.path.join(root, 'Files/scripts/install.sh'), os.path.join(root, 'Files/scripts/install.sh.sig.cms'))
    manifest = METADATA + '\n' + blocks(root, 'vnfd.mf') + '''-----BEGIN PGP SIGNATURE-----
aGVsbG8=
-----END PGP SIGNATURE-----
trailing content
'''
    write(root, 'vnfd.mf', manifest)


if __name__ == '__main__':
    keys = tempfile.mkdtemp()
    openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '36500', '-subj', '/CN=Example VNF provider',
            '-keyout', keys + '/key.pem', '-out', keys + '/cert.pem')
    valid(keys)
    problems()
    signatures(keys)
    shutil.rmtree(keys)
