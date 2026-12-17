#!/usr/bin/env python3

# Generates the ETSI GS NFV-SOL 004 V3.3.1 VNF package examples (sol004-*), including the
# digests in the manifests and the CMS signatures and X.509 certificates (with a throwaway
# self-signed key). Requires openssl.

import hashlib
import os
import shutil
import subprocess
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))

META = '''TOSCA-Meta-File-Version: 1.0
CSAR-Version: 1.1
Created-By: Puccini
Entry-Definitions: Definitions/vnfd.yaml
'''

VNFD = '''tosca_definitions_version: tosca_simple_yaml_1_3

description: VNF package according to ETSI GS NFV-SOL 004

data_types:

  # Minimal version of the ETSI GS NFV-SOL 001 checksum data type
  tosca.datatypes.nfv.ChecksumData:
    derived_from: tosca.datatypes.Root
    properties:
      algorithm:
        type: string
      hash:
        type: string

artifact_types:

  # Minimal version of the ETSI GS NFV-SOL 001 software image artifact type
  tosca.artifacts.nfv.SwImage:
    derived_from: tosca:Deployment.Image
    properties:
      checksum:
        type: tosca.datatypes.nfv.ChecksumData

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
      flavour_id:
        type: string
      flavour_description:
        type: string

  # Minimal version of the ETSI GS NFV-SOL 001 VDU node type
  tosca.nodes.nfv.Vdu.Compute:
    derived_from: tosca:Root

  # The required properties have their values as constraints and default values (ETSI GS NFV-SOL
  # 001 clause 6.8.1.8)
  Example.VNF:
    derived_from: tosca.nodes.nfv.VNF
    properties:
      descriptor_id:
        type: string
        constraints: [ valid_values: [ 2116fd24-83f2-416b-bf3c-ca1964793aca ] ]
        default: 2116fd24-83f2-416b-bf3c-ca1964793aca
      descriptor_version:
        type: string
        constraints: [ valid_values: [ '1.0' ] ]
        default: '1.0'
      provider:
        type: string
        constraints: [ valid_values: [ Example ] ]
        default: Example
      product_name:
        type: string
        constraints: [ valid_values: [ Example VNF ] ]
        default: Example VNF
      software_version:
        type: string
        constraints: [ equal: 1.0.0 ]
        default: 1.0.0
      vnfm_info:
        type: list
        entry_schema:
          type: string
          constraints: [ valid_values: [ 'etsivnfm:v3.3.1', '0:example-vnfm' ] ]
        default: [ 'etsivnfm:v3.3.1', '0:example-vnfm' ]
      flavour_id:
        type: string
        constraints: [ valid_values: [ simple ] ]
        default: simple
      flavour_description:
        type: string
        constraints: [ valid_values: [ '' ] ]
        default: ''
    artifacts:
      image:
        type: tosca.artifacts.nfv.SwImage
        file: ../Files/image.tar
        properties:
          checksum:
            algorithm: sha-256
            hash: '%(image_hash)s'
      install:
        type: tosca:Implementation
        file: ../Files/scripts/install.sh

topology_template:

  # Single deployment flavour design (ETSI GS NFV-SOL 001 clause 6.11.3)
  substitution_mappings:
    node_type: Example.VNF

  node_templates:

    vnf:
      type: Example.VNF
      interfaces:
        Standard:
          operations:
            # Name of an artifact (TOSCA 1.3 section 3.6.16), not a file
            create: install

    vdu:
      type: tosca.nodes.nfv.Vdu.Compute
'''

IMAGE = 'image\n'
IMAGE_HASH = hashlib.sha256(IMAGE.encode()).hexdigest()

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

# Without compatible_specification_versions, a package conforming to a version prior to 2.7.1
# (table 4.3.2-1 note 4)
LEGACY_METADATA = '''metadata:
vnf_provider_id: Example
vnf_product_name: Example VNF
vnf_release_date_time: 2020-08-01T10:00:00+03:00
vnf_package_version: 1.0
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


def sign(keys, path, out, certs=True, pem=True, ber=False):
    args = ['cms', '-sign', '-binary', '-in', path, '-signer', keys + '/cert.pem', '-inkey', keys + '/key.pem',
            '-outform', 'PEM' if pem else 'DER', '-out', out]
    if not certs:
        args.append('-nocerts')
    if ber:
        # Indefinite-length (BER) encoding
        args.append('-stream')
    openssl(*args)


def sign_all(keys, root, manifest):
    # Signs each artifact that is not signed yet (SOL004 clause 5.4): all files except the
    # manifest, signatures and certificates
    signed = set()
    for path in files(root, manifest):
        if '.sig.' in os.path.basename(path):
            signed.add(path.split('.sig.')[0])
    for path in files(root, manifest):
        if ('.sig.' in os.path.basename(path)) or path.endswith('.cert'):
            continue
        if (path not in signed) and (os.path.splitext(path)[0] not in signed):
            sign(keys, os.path.join(root, path), os.path.join(root, path + '.sig.cms'))


def sign_manifest(keys, root, manifest, name='vnfd.mf'):
    write(root, name, manifest)
    signature = os.path.join(tempfile.mkdtemp(), name + '.cms')
    sign(keys, os.path.join(root, name), signature)
    with open(signature) as f:
        write(root, name, manifest + f.read())


def zip_directory(root, path):
    # Deterministic, so that regenerating does not change the file
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as z:
        for name in files(root, None):
            info = zipfile.ZipInfo(name, date_time=(2020, 8, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            with open(os.path.join(root, name), 'rb') as f:
                z.writestr(info, f.read())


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
            if (manifest is None) or (path != manifest):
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


def base(root, meta_extra, image_hash=IMAGE_HASH):
    if os.path.exists(root):
        shutil.rmtree(root)
    write(root, 'TOSCA-Metadata/TOSCA.meta', META + meta_extra)
    write(root, 'Definitions/vnfd.yaml', VNFD % {'image_hash': image_hash})
    write(root, 'Files/image.tar', IMAGE)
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
    # Non-MANO artifact, indefinite-length (BER) encoded signature with the certificate
    sign(keys, os.path.join(root, 'Files/onap/ves.yaml'), os.path.join(root, 'Files/onap/ves.yaml.sig.cms'), pem=False, ber=True)
    # All other files, including TOSCA.meta, the VNFD, the change log, licenses and tests
    sign_all(keys, root, 'vnfd.mf')

    # The algorithm may be indicated in the hash instead of "Algorithm" (SOL004 clause 4.3.2)
    tests = 'Files/Tests/README.txt'
    metadata = METADATA.replace('2020-08-01T10:00:00+03:00', '2020-08-01t10:00:00z')
    manifest = metadata + '\n' + blocks(root, 'vnfd.mf', overrides={
        tests: (None, 'SHA-256:' + digest(root, tests)),
    }) + '''non_mano_artifact_sets:
onap_ves_events:
Source: Files/onap/ves.yaml
'''
    sign_manifest(keys, root, manifest)


def problems():
    root = os.path.join(HERE, 'sol004-problems')
    base(root, '''ETSI-Entry-Manifest: vnfd.mf
Entry-Manifest: VNFD.mf
ETSI-Entry-Change-Log: Files/ChangeLog.txt
ETSI-Entry-Tests: Files/Testing
''', image_hash='0' * 64)
    # Software image path relative to the root of the archive instead of to the document
    with open(os.path.join(root, 'Definitions/vnfd.yaml')) as f:
        vnfd = f.read()
    write(root, 'Definitions/vnfd.yaml', vnfd
          .replace('file: ../Files/image.tar', 'file: Files/image.tar')
          .replace('    node_type: Example.VNF\n', '    node_type: tosca.nodes.nfv.VNF\n')
          .replace('''    vdu:
''', '''    generic:
      type: tosca.nodes.nfv.VNF
      properties:
        descriptor_id: 2116fd24-83f2-416b-bf3c-ca1964793aca
        descriptor_version: '1.0'
        provider: Example
        product_name: Example VNF
        software_version: 1.0.0
        vnfm_info: [ 'etsivnfm:v3.3.1', '0:example-vnfm' ]
        flavour_id: simple
        flavour_description: ''

    vdu:
'''))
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


def checks(keys):
    root = os.path.join(HERE, 'sol004-checks')
    base(root, '''ETSI-Entry-Manifest: vnfd.mf
ETSI-Entry-Change-Log: Files/ChangeLog.txt
ETSI-Entry-Certificate: Files/Certificates/vnfd.cert

ETSI-Entry-Licenses: Files/Licenses

Name: Files/scripts/missing.sh
Content-Type: application/x-sh
''', image_hash='0' * 64)
    write(root, 'Files/ChangeLog.txt', CHANGE_LOG.replace('1.0 (', '1.0.1 ('))
    # Operation implementation artifact that is not signed
    write(root, 'Files/scripts/configure.sh', '#!/bin/sh\necho configure\n')
    with open(os.path.join(root, 'Definitions/vnfd.yaml')) as f:
        vnfd = f.read()
    # ETSI GS NFV-SOL 001 clauses 6.8.1.8 and 6.11.3: no constraint for "provider", no default for
    # "product_name", a "flavour_description" default that is not empty, no substitution mappings
    # and no node templates other than the VNF
    vnfd = vnfd.replace('''            create: install
''', '''            create: install
            configure: ../Files/scripts/configure.sh
''') \
        .replace("        constraints: [ valid_values: [ Example ] ]\n", "") \
        .replace("        default: Example VNF\n", "") \
        .replace("""        constraints: [ valid_values: [ '' ] ]
        default: ''""", """        constraints: [ valid_values: [ ' ' ] ]
        default: ' '""") \
        .replace('''  # Single deployment flavour design (ETSI GS NFV-SOL 001 clause 6.11.3)
  substitution_mappings:
    node_type: Example.VNF

''', '') \
        .replace('''
    vdu:
      type: tosca.nodes.nfv.Vdu.Compute
''', '')
    write(root, 'Definitions/vnfd.yaml', vnfd)
    os.makedirs(os.path.join(root, 'Files/Certificates'))
    shutil.copy(keys + '/cert.pem', os.path.join(root, 'Files/Certificates/vnfd.cert'))
    # Both certificate file naming schemes
    sign(keys, os.path.join(root, 'Files/image.tar'), os.path.join(root, 'Files/image.tar.sig.cms'), certs=False)
    shutil.copy(keys + '/cert.pem', os.path.join(root, 'Files/image.tar.cert'))
    sign(keys, os.path.join(root, 'Files/scripts/install.sh'), os.path.join(root, 'Files/scripts/install.sh.sig.cms'), certs=False)
    shutil.copy(keys + '/cert.pem', os.path.join(root, 'Files/scripts/install.cert'))
    # Certificates-only PKCS#7 (no signer)
    openssl('crl2pkcs7', '-nocrl', '-certfile', keys + '/cert.pem', '-out', os.path.join(root, 'Files/onap/ves.yaml.sig.cms'))

    manifest = METADATA + '\n' + blocks(root, 'vnfd.mf') + '''non_mano_artifact_sets:
onap_ves_events:
Source: Files/onap/ves.yaml
'''
    sign_manifest(keys, root, manifest)


NO_META_VNFD_METADATA = '''metadata:
  template_name: Example VNF
  template_author: Example
  template_version: '1.1'

'''


def no_meta(root, signed=None, version="'1.1'"):
    # CSAR without TOSCA-Metadata directory (SOL004 clause 4.1.3)
    if os.path.exists(root):
        shutil.rmtree(root)
    vnfd = (VNFD % {'image_hash': IMAGE_HASH}) \
        .replace('description:', NO_META_VNFD_METADATA.replace("'1.1'", version) + 'description:', 1) \
        .replace('../Files/', 'Files/')
    write(root, 'vnfd.yaml', vnfd)
    write(root, 'Files/image.tar', IMAGE)
    write(root, 'Files/scripts/install.sh', '#!/bin/sh\necho install\n')
    write(root, 'Tests/README.txt', 'Example VNF tests\n')
    if signed is not None:
        write(root, 'ChangeLog.txt', CHANGE_LOG)
        write(root, 'Licenses/LICENSE.txt', 'Example license term for the whole VNF\n')


def no_meta_packages(keys):
    # Option 2: the complete CSAR is signed, in a folder of the zip file with its signature and
    # certificate, and the manifest has a digest only for the image
    root = os.path.join(HERE, 'sol004-signed')
    if os.path.exists(root):
        shutil.rmtree(root)
    inner = tempfile.mkdtemp()
    no_meta(inner, signed=True)
    shutil.copy(keys + '/cert.pem', os.path.join(inner, 'vnfd.cert'))
    # Artifacts are signed individually in option 2 too (SOL004 table 5.2-1)
    sign(keys, os.path.join(inner, 'Files/image.tar'), os.path.join(inner, 'Files/image.tar.sig.cms'))
    sign(keys, os.path.join(inner, 'Files/scripts/install.sh'), os.path.join(inner, 'Files/scripts/install.sh.sig.cms'))
    sign_all(keys, inner, 'vnfd.mf')
    sign_manifest(keys, inner, LEGACY_METADATA + '\n' + blocks(inner, 'vnfd.mf', overrides=dict(
        (path, (None, '')) for path in files(inner, 'vnfd.mf') if path != 'Files/image.tar')))
    os.makedirs(os.path.join(root, 'package'))
    csar = os.path.join(root, 'package/vnfd.csar')
    zip_directory(inner, csar)
    sign(keys, csar, os.path.join(root, 'package/vnfd.cms'))
    shutil.copy(keys + '/cert.pem', os.path.join(root, 'package/vnfd.cert'))
    shutil.rmtree(inner)

    # Option 2 without signature of the complete CSAR
    root = os.path.join(HERE, 'sol004-signed-problems')
    if os.path.exists(root):
        shutil.rmtree(root)
    inner = tempfile.mkdtemp()
    no_meta(inner, version="'1.0'")
    sign_manifest(keys, inner, METADATA + '\n' + blocks(inner, 'vnfd.mf', overrides=dict(
        (path, (None, '')) for path in files(inner, 'vnfd.mf'))))
    os.makedirs(root)
    zip_directory(inner, os.path.join(root, 'vnfd.csar'))
    shutil.rmtree(inner)


if __name__ == '__main__':
    keys = tempfile.mkdtemp()
    openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '36500', '-subj', '/CN=Example VNF provider',
            '-keyout', keys + '/key.pem', '-out', keys + '/cert.pem')
    valid(keys)
    problems()
    signatures(keys)
    checks(keys)
    no_meta_packages(keys)
    shutil.rmtree(keys)
