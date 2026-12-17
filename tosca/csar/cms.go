package csar

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
)

const oidSignedData = "1.2.840.113549.1.7.2"

// Parses a signature container in CMS (IETF RFC 5652) or PKCS#7 (IETF RFC 2315) format, in PEM
// (IETF RFC 7468) or binary encoding, which must be SignedData with at least one signer, returning
// whether it includes at least one X.509 certificate
func parseSignatureFile(data []byte) (bool, error) {
	if block, _ := pem.Decode(data); block != nil {
		data = block.Bytes
	}
	return parseSignedData(data)
}

// Parses a CMS ContentInfo (IETF RFC 5652) that must contain SignedData with at least one signer,
// returning whether it includes at least one X.509 certificate. CMS is BER-encoded (IETF RFC 5652
// clause 1.2 and IETF RFC 7468 clause 9), so it is first converted to DER.
func parseSignedData(data []byte) (bool, error) {
	der, err := berToDER(data)
	if err != nil {
		return false, fmt.Errorf("not a BER-encoded ContentInfo: %s", err.Error())
	}

	var contentInfo struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if rest, err := asn1.Unmarshal(der, &contentInfo); err != nil {
		return false, fmt.Errorf("not a ContentInfo")
	} else if len(rest) > 0 {
		return false, fmt.Errorf("trailing data after ContentInfo")
	}
	if contentInfo.ContentType.String() != oidSignedData {
		return false, fmt.Errorf("content type is %s instead of signedData (%s)", contentInfo.ContentType.String(), oidSignedData)
	}

	var signedData asn1.RawValue
	if _, err := asn1.Unmarshal(contentInfo.Content.Bytes, &signedData); err != nil {
		return false, fmt.Errorf("malformed SignedData")
	}
	if (signedData.Class != asn1.ClassUniversal) || (signedData.Tag != asn1.TagSequence) {
		return false, fmt.Errorf("SignedData is not a SEQUENCE")
	}

	// SignedData ::= SEQUENCE { version, digestAlgorithms, encapContentInfo, certificates [0] IMPLICIT OPTIONAL, crls [1] IMPLICIT OPTIONAL, signerInfos }
	fields, err := asn1Children(signedData.Bytes)
	if err != nil {
		return false, err
	}
	if len(fields) < 4 {
		return false, fmt.Errorf("SignedData is incomplete")
	}
	if !isUniversal(fields[0], asn1.TagInteger) {
		return false, fmt.Errorf("SignedData version is not an INTEGER")
	}
	if !isUniversal(fields[1], asn1.TagSet) {
		return false, fmt.Errorf("SignedData digestAlgorithms is not a SET")
	}
	if !isUniversal(fields[2], asn1.TagSequence) || !startsWithOID(fields[2]) {
		return false, fmt.Errorf("SignedData encapContentInfo is not a SEQUENCE starting with a content type")
	}
	last := fields[len(fields)-1]
	if !isUniversal(last, asn1.TagSet) {
		return false, fmt.Errorf("SignedData does not end with signerInfos")
	}
	nextTag := 0
	for _, field := range fields[3 : len(fields)-1] {
		if (field.Class != asn1.ClassContextSpecific) || (field.Tag < nextTag) || (field.Tag > 1) {
			return false, fmt.Errorf("SignedData has an unexpected field between encapContentInfo and signerInfos")
		}
		nextTag = field.Tag + 1
	}

	// SignerInfo ::= SEQUENCE { version, sid, digestAlgorithm, signedAttrs [0] IMPLICIT OPTIONAL, signatureAlgorithm, signature OCTET STRING, unsignedAttrs [1] IMPLICIT OPTIONAL }
	signerInfos, err := asn1Children(last.Bytes)
	if err != nil {
		return false, err
	}
	if len(signerInfos) == 0 {
		return false, fmt.Errorf("SignedData does not have a signer (signerInfos is empty)")
	}
	for _, signerInfo := range signerInfos {
		if (signerInfo.Class != asn1.ClassUniversal) || (signerInfo.Tag != asn1.TagSequence) {
			return false, fmt.Errorf("SignerInfo is not a SEQUENCE")
		}
		signerFields, err := asn1Children(signerInfo.Bytes)
		if err != nil {
			return false, err
		}
		if err := checkSignerInfo(signerFields); err != nil {
			return false, err
		}
	}

	for _, field := range fields[3 : len(fields)-1] {
		if (field.Class == asn1.ClassContextSpecific) && (field.Tag == 0) {
			certificates, err := asn1Children(field.Bytes)
			if err != nil {
				return false, err
			}
			for _, certificate := range certificates {
				if _, err := x509.ParseCertificate(certificate.FullBytes); err == nil {
					return true, nil
				}
			}
		}
	}

	return false, nil
}

// SignerInfo ::= SEQUENCE { version CMSVersion, sid SignerIdentifier, digestAlgorithm, signedAttrs [0]
// IMPLICIT OPTIONAL, signatureAlgorithm, signature OCTET STRING, unsignedAttrs [1] IMPLICIT OPTIONAL }
// (IETF RFC 5652 clause 5.3; the same structure in IETF RFC 2315 clause 9.2)
func checkSignerInfo(fields []asn1.RawValue) error {
	index := 0
	next := func() *asn1.RawValue {
		if index < len(fields) {
			index++
			return &fields[index-1]
		}
		return nil
	}

	if field := next(); (field == nil) || !isUniversal(*field, asn1.TagInteger) {
		return fmt.Errorf("SignerInfo version is not an INTEGER")
	}
	// SignerIdentifier ::= CHOICE { issuerAndSerialNumber, subjectKeyIdentifier [0] }
	if field := next(); (field == nil) || !(isUniversal(*field, asn1.TagSequence) || ((field.Class == asn1.ClassContextSpecific) && (field.Tag == 0))) {
		return fmt.Errorf("SignerInfo does not have a signer identifier")
	}
	if field := next(); (field == nil) || !isUniversal(*field, asn1.TagSequence) || !startsWithOID(*field) {
		return fmt.Errorf("SignerInfo digestAlgorithm is not an AlgorithmIdentifier")
	}
	field := next()
	if (field != nil) && (field.Class == asn1.ClassContextSpecific) && (field.Tag == 0) {
		field = next()
	}
	if (field == nil) || !isUniversal(*field, asn1.TagSequence) || !startsWithOID(*field) {
		return fmt.Errorf("SignerInfo signatureAlgorithm is not an AlgorithmIdentifier")
	}
	if field := next(); (field == nil) || !isUniversal(*field, asn1.TagOctetString) {
		return fmt.Errorf("SignerInfo does not have a signature")
	} else if len(field.Bytes) == 0 {
		return fmt.Errorf("SignerInfo has an empty signature")
	}
	if field := next(); (field != nil) && !((field.Class == asn1.ClassContextSpecific) && (field.Tag == 1)) {
		return fmt.Errorf("SignerInfo has an unexpected field after the signature")
	}
	if index < len(fields) {
		return fmt.Errorf("SignerInfo has an unexpected field after the signature")
	}
	return nil
}

func isUniversal(value asn1.RawValue, tag int) bool {
	return (value.Class == asn1.ClassUniversal) && (value.Tag == tag)
}

// Whether the constructed value's first element is an OBJECT IDENTIFIER
func startsWithOID(value asn1.RawValue) bool {
	children, err := asn1Children(value.Bytes)
	return (err == nil) && (len(children) > 0) && isUniversal(children[0], asn1.TagOID)
}

func asn1Children(data []byte) ([]asn1.RawValue, error) {
	var children []asn1.RawValue
	for len(data) > 0 {
		var child asn1.RawValue
		var err error
		if data, err = asn1.Unmarshal(data, &child); err != nil {
			return nil, err
		}
		children = append(children, child)
	}
	return children, nil
}

// Whether the data contains an X.509 certificate, in PEM or DER
func hasCertificate(data []byte) bool {
	rest := data
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			if _, err := x509.ParseCertificate(block.Bytes); err == nil {
				return true
			}
		}
	}
	_, err := x509.ParseCertificate(data)
	return err == nil
}

//
// BER to DER (ITU-T X.690)
//

// Converts BER to DER as far as the structure is concerned: indefinite lengths become definite,
// lengths become minimal, and constructed strings become primitive. (DER sorting of SET OF and
// canonical values are not needed for parsing the structure.)
func berToDER(data []byte) ([]byte, error) {
	der, rest, err := berElement(data, 0)
	if err != nil {
		return nil, err
	}
	if len(rest) > 0 {
		return nil, errors.New("trailing data")
	}
	return der, nil
}

const berMaxDepth = 64

// Universal string types that may use the constructed form in BER
var berStringTags = map[byte]bool{4: true, 12: true, 18: true, 19: true, 20: true, 21: true, 22: true, 23: true, 24: true, 25: true, 26: true, 27: true, 28: true, 30: true}

func berElement(data []byte, depth int) ([]byte, []byte, error) {
	if depth > berMaxDepth {
		return nil, nil, errors.New("nested too deeply")
	}
	if len(data) < 2 {
		return nil, nil, errors.New("truncated element")
	}

	// Identifier
	index := 1
	if data[0]&0x1f == 0x1f {
		for {
			if index >= len(data) {
				return nil, nil, errors.New("truncated tag")
			}
			b := data[index]
			index++
			if b&0x80 == 0 {
				break
			}
		}
	}
	identifier := data[:index]
	constructed := data[0]&0x20 != 0
	universalTag := byte(0xff)
	if (data[0]&0xc0 == 0) && (data[0]&0x1f != 0x1f) {
		universalTag = data[0] & 0x1f
	}

	// Length
	if index >= len(data) {
		return nil, nil, errors.New("truncated length")
	}
	lengthByte := data[index]
	index++

	var children [][]byte
	var content []byte
	if lengthByte == 0x80 {
		// Indefinite length: contents end with end-of-contents octets
		if !constructed {
			return nil, nil, errors.New("indefinite length of primitive element")
		}
		for {
			if len(data)-index < 2 {
				return nil, nil, errors.New("missing end-of-contents")
			}
			if (data[index] == 0) && (data[index+1] == 0) {
				index += 2
				break
			}
			child, rest, err := berElement(data[index:], depth+1)
			if err != nil {
				return nil, nil, err
			}
			children = append(children, child)
			index = len(data) - len(rest)
		}
	} else {
		length := 0
		if lengthByte&0x80 == 0 {
			length = int(lengthByte)
		} else {
			// BER allows leading zero octets (X.690 clause 8.1.3.5)
			count := int(lengthByte & 0x7f)
			if count == 0x7f {
				return nil, nil, errors.New("reserved length octet")
			}
			if len(data)-index < count {
				return nil, nil, errors.New("truncated length")
			}
			for i := 0; i < count; i++ {
				if length > (len(data) >> 8) {
					return nil, nil, errors.New("length exceeds data")
				}
				length = (length << 8) | int(data[index])
				index++
			}
		}
		if (length < 0) || (length > len(data)-index) {
			return nil, nil, errors.New("length exceeds data")
		}
		content = data[index : index+length]
		index += length

		if constructed {
			rest := content
			for len(rest) > 0 {
				child, rest_, err := berElement(rest, depth+1)
				if err != nil {
					return nil, nil, err
				}
				children = append(children, child)
				rest = rest_
			}
		}
	}

	if constructed {
		switch {
		case universalTag == 3:
			// Constructed BIT STRING: concatenate the segments; only the last may have unused bits
			var bits []byte
			unused := byte(0)
			for _, child := range children {
				childContent, err := derPrimitiveContent(child, 3)
				if err != nil {
					return nil, nil, err
				}
				if len(childContent) == 0 {
					return nil, nil, errors.New("malformed BIT STRING segment")
				}
				unused = childContent[0]
				bits = append(bits, childContent[1:]...)
			}
			content = append([]byte{unused}, bits...)
			identifier = []byte{3}

		case berStringTags[universalTag]:
			// Constructed string: concatenate the segments
			var concatenated []byte
			for _, child := range children {
				childContent, err := derPrimitiveContent(child, universalTag)
				if err != nil {
					return nil, nil, err
				}
				concatenated = append(concatenated, childContent...)
			}
			content = concatenated
			identifier = []byte{universalTag}

		default:
			var concatenated []byte
			for _, child := range children {
				concatenated = append(concatenated, child...)
			}
			content = concatenated
		}
	}

	der := make([]byte, 0, len(identifier)+6+len(content))
	der = append(der, identifier...)
	der = append(der, derLength(len(content))...)
	der = append(der, content...)
	return der, data[index:], nil
}

// The content of a DER primitive element with the universal tag
func derPrimitiveContent(der []byte, tag byte) ([]byte, error) {
	if (len(der) < 2) || (der[0] != tag) {
		return nil, errors.New("malformed constructed string segment")
	}
	var raw asn1.RawValue
	if _, err := asn1.Unmarshal(der, &raw); err != nil {
		return nil, err
	}
	return raw.Bytes, nil
}

func derLength(length int) []byte {
	if length < 0x80 {
		return []byte{byte(length)}
	}
	var bytes []byte
	for length > 0 {
		bytes = append([]byte{byte(length)}, bytes...)
		length >>= 8
	}
	return append([]byte{0x80 | byte(len(bytes))}, bytes...)
}
