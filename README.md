# 4d-plugin-convert-certificate
Convert P12 (PFX, PKCS#12) format certificate to PEM

### Platform

| carbon | cocoa | win32 | win64 |
|:------:|:-----:|:---------:|:---------:|
||<img src="https://cloud.githubusercontent.com/assets/1725068/22371562/1b091f0a-e4db-11e6-8458-8653954a7cce.png" width="24" height="24" />|<img src="https://cloud.githubusercontent.com/assets/1725068/22371562/1b091f0a-e4db-11e6-8458-8653954a7cce.png" width="24" height="24" />|<img src="https://cloud.githubusercontent.com/assets/1725068/22371562/1b091f0a-e4db-11e6-8458-8653954a7cce.png" width="24" height="24" />|

### Version

<img width="32" height="32" src="https://user-images.githubusercontent.com/1725068/73986501-15964580-4981-11ea-9ac1-73c5cee50aae.png"> <img src="https://user-images.githubusercontent.com/1725068/73987971-db2ea780-4984-11ea-8ada-e25fb9c3cf4e.png" width="32" height="32" />

### Releases

[Releases](https://github.com/miyako/4d-plugin-convert-certificate/releases): `v2.1.0` is the latest release: universal (`arm64` + `x86_64`), signed and notarized, built with OpenSSL 3.5.9. Older releases (`2.0.0` and earlier) use OpenSSL 1.1.0g and are Intel-only on macOS.

---

# Convert certificate

Converts a PKCS#12 file (`.p12`, `.pfx`) into a PEM certificate and a PEM private key, creates an RSA key pair, a certificate signing request and a self-signed certificate, and decodes a certificate into its fields or into the text that `openssl x509` prints. All the work is done by OpenSSL 3.5.9 (LTS), built from source and linked statically into the plugin, so nothing needs to be installed on the machine. (Up to `2.0.0` the plugin used OpenSSL 1.1.0g.) Every result is returned in an output parameter; no command has a function result.

| Command | Returns | Purpose |
|---|---|---|
| [P12 TO PEM](#p12-to-pem) | certificate and private key (`Text`, PEM) | Extract the certificate and the private key from a PKCS#12 `BLOB`. |
| [MAKE CERTIFICATE](#make-certificate) | request, certificate, public key, private key (`Text`, PEM) | Generate a new RSA key pair, a signing request and a self-signed certificate. |
| [CERTIFICATE TO TEXT](#certificate-to-text) | text (`Text`) | The complete printout of `openssl x509 -noout -text`. |
| [PARSE CERTIFICATE](#parse-certificate) | names and values (two `Text` arrays) | Read individual fields: subject, issuer, serial, dates, fingerprints, public key, … |

[CERTIFICATE TO TEXT](#certificate-to-text) and [PARSE CERTIFICATE](#parse-certificate) are in the source tree but not in the published `2.1.0` release.

**Platforms:** macOS 11.5 or later, Windows 64-bit.

---

## Requirements & platform notes

- **Failure is silent.** No command raises a 4D error or sets `OK`. When something goes wrong (wrong password, invalid data, unknown field name, text that is not a certificate, …) the affected output parameters are returned empty: empty text, or arrays with no elements. Test the outputs with `Length` before using them.
- **Private keys are returned unencrypted.** The commands that produce a private key return it as a plain PEM block with no passphrase (`-----BEGIN RSA PRIVATE KEY-----`, PKCS#1, for an RSA key), even [P12 TO PEM](#p12-to-pem), where you pass a password. Treat the text like a password: don't log it, and protect any file you write it to.
- **Key types.** [MAKE CERTIFICATE](#make-certificate) always creates an RSA key. [P12 TO PEM](#p12-to-pem) exports any key type (RSA, EC, Ed25519, …); see its description for the PEM format of each (from `2.1.0`; up to `2.0.0` it returned an empty key for anything but RSA).
- **Legacy algorithms.** OpenSSL 3 moved old algorithms (MDC2, RC2, RC4, single DES, …) into its *legacy* provider. The plugin loads it at startup (built in, nothing to install), so the `MDC2` digest and PKCS#12 files encrypted with RC2 or RC4 (exported by older tools) still work.
- **All parameters are mandatory.** There are no optional forms; pass a variable for every output parameter.
- **Thread-safe.** All commands are declared thread-safe in the plugin manifest and can be called from preemptive processes.
- **Apple silicon.** Releases from `2.1.0` are universal (`arm64` + `x86_64`). The published `2.0.0` build contains an Intel (`x86_64`) binary only, so on Apple silicon it needs 4D running under Rosetta.

---

## P12 TO PEM

### Syntax

```4d
P12 TO PEM (pfx ; password ; certificate ; privateKey)
```

| Parameter | Type | Description |
|---|---|---|
| `pfx` | BLOB | → Content of a PKCS#12 file (`.p12`, `.pfx`) |
| `password` | Text | → Password of the PKCS#12 file (may be empty) |
| `certificate` | Text | ← Certificate in PEM format |
| `privateKey` | Text | ← Private key in PEM format (unencrypted; PKCS#1 for an RSA key) |
| Result | — | None: the results are returned in `certificate` and `privateKey` |

### Description

`P12 TO PEM` decodes the PKCS#12 data in `pfx` with `password` (passed to OpenSSL as UTF-8) and returns:

- in `certificate`, the certificate that belongs to the private key, as a `-----BEGIN CERTIFICATE-----` block;
- in `privateKey`, the private key, **not encrypted**, in the traditional format of its type: `-----BEGIN RSA PRIVATE KEY-----` (PKCS#1) for RSA, `-----BEGIN EC PRIVATE KEY-----` for EC. Key types that have no such format (Ed25519, Ed448, …) are returned as `-----BEGIN PRIVATE KEY-----` (PKCS#8). The password is only used to open the PKCS#12 file; it does not protect the returned key.

Both current PKCS#12 files (AES-256 + PBKDF2, the default of OpenSSL 3) and legacy ones (3DES or RC2-40, as written by `openssl pkcs12 -legacy`, OpenSSL 1.x and many older tools) can be read.

Any additional CA certificates stored in the PKCS#12 file are ignored; only the main certificate is returned.

If the data can't be decoded or the password is wrong, both outputs are empty. If the file contains no certificate, `certificate` is empty; if it contains no key, `privateKey` is empty. (Up to `2.0.0`, those cases handed a missing object to OpenSSL instead of skipping it, a non-RSA key gave an empty `privateKey`, and every call leaked the decoded key and certificate; fixed in `2.1.0`.)

### Example

Illustrative example (not from the plugin's own test database): read a `.pfx` file and write the two PEM files into the database folder.

```4d
var $pfx : Blob
var $path; $cert; $key : Text

$path:=Select document(""; ".pfx;.p12"; "Select a PKCS#12 file"; 0)
If (OK=1)
	DOCUMENT TO BLOB(Document; $pfx)
	P12 TO PEM($pfx; "my password"; $cert; $key)
	If ((Length($cert)#0) & (Length($key)#0))
		TEXT TO DOCUMENT(Get 4D folder(Database folder)+"cert.pem"; $cert; "us-ascii"; Document with LF)
		TEXT TO DOCUMENT(Get 4D folder(Database folder)+"key.pem"; $key; "us-ascii"; Document with LF)
	Else
		ALERT("Wrong password, or not a PKCS#12 file with a certificate and a key.")
	End if
End if
```

The file dialog and document commands differ between 4D versions; check the Language Reference for your version if one of them doesn't match.

---

## MAKE CERTIFICATE

### Syntax

```4d
MAKE CERTIFICATE (hash ; length ; days ; keys ; values ; request ; certificate ; publicKey ; privateKey)
```

| Parameter | Type | Description |
|---|---|---|
| `hash` | Longint | → Digest used to sign the request and the certificate (see the constants below) |
| `length` | Longint | → RSA key size in bits, e.g. `2048` |
| `days` | Longint | → Validity of the certificate in days, starting now |
| `keys` | Text array | → Names of the subject fields (`C`, `ST`, `L`, `O`, `OU`, `CN`, `emailAddress`, …) |
| `values` | Text array | → Values of the subject fields, in the same order as `keys` |
| `request` | Text | ← Certificate signing request (PKCS#10) in PEM format |
| `certificate` | Text | ← Self-signed X.509 certificate in PEM format |
| `publicKey` | Text | ← RSA public key in PEM format (PKCS#1) |
| `privateKey` | Text | ← RSA private key in PEM format (PKCS#1, unencrypted) |
| Result | — | None: the results are returned in the four output parameters |

Constants for `hash` (theme *Hashing Algorithm*):

| Constant | Value |
|---|---|
| `MD5` | 0 |
| `SHA1` | 1 |
| `SHA224` | 2 |
| `SHA256` | 3 |
| `SHA384` | 4 |
| `SHA512` | 5 |
| `MDC2` | 6 |
| `RIPEMD160` | 7 |

### Description

`MAKE CERTIFICATE` works in two steps:

1. It generates a new RSA key pair of `length` bits (public exponent 65537) and builds a certificate signing request whose subject is made from `keys` and `values`, signed with the `hash` digest. The request, the public key and the private key are returned in `request`, `publicKey` and `privateKey`.
2. It reads the request back, checks its signature, and issues a self-signed certificate from it: same subject and issuer, version 3, serial number `1`, valid from now for `days` days, signed with the new private key and the same digest. It is returned in `certificate`.

Details worth knowing:

- **`hash`**: any value outside 0 to 7 falls back to SHA-256. Use `SHA256` or stronger; MD5 and SHA-1 signatures are rejected by current browsers and operating systems, and `MDC2` and `RIPEMD160` signatures are understood by very few programs.
- **`length`**: 2048 or more is recommended. Key generation time grows quickly with the size. Values above 16384 return empty outputs without generating anything (fixed in `2.1.0`; up to `2.0.0` the process could stay busy for a very long time). OpenSSL 3 rejects sizes below 512 bits, which also leaves every output empty.
- **`days`**: a value so large that the end date can't be represented returns an empty `certificate` (fixed in `2.1.0`; up to `2.0.0` the multiplication into seconds overflowed).
- **`keys` / `values`**: the two arrays **must** have the same size; otherwise the subject is left empty, silently, and the request and certificate are still produced. Pairs are added in array order, **including element 0**; a pair whose key or value is empty is skipped, so an unused element 0 is harmless. Field names can be OpenSSL short names (`CN`), long names (`commonName`) or dotted OIDs; a pair with an unknown name, or with a value the field doesn't allow (for example a `C` that isn't two letters), is skipped silently. Values are passed to OpenSSL as UTF-8, so accented and non-Latin text (`東京都`) is stored correctly, as a `UTF8String` (from `2.1.0`; up to `2.0.0` values were passed as ASCII and non-ASCII text was garbled). Plain ASCII values are encoded as before.
- **`certificate`** contains no X.509 extensions (no Subject Alternative Name, no basic constraints). Current browsers ignore the `CN` when they check the host name and require a Subject Alternative Name, so they reject this certificate for HTTPS even after you trust it. It is fine for testing 4D's own TLS setup and for clients that don't check the host name.
- **`publicKey`** is a `-----BEGIN RSA PUBLIC KEY-----` block (PKCS#1), not the more common `-----BEGIN PUBLIC KEY-----` (SubjectPublicKeyInfo) form. **`privateKey`** is a `-----BEGIN RSA PRIVATE KEY-----` block without encryption.
- **`request`** is a PKCS#10 version 1 request (version field `0`). Up to `2.0.0` the plugin wrote the invalid version value `1`, which OpenSSL 3 and some certificate authorities reject; fixed in `2.1.0`.
- If key generation or the request fails, all four outputs are empty. If only the certificate step fails, `certificate` is empty and the other three outputs are still returned.

### Example

From the plugin's original README: create a certificate and key for 4D's web server, then restart it.

```4d
ARRAY TEXT($k;7)
ARRAY TEXT($v;7)

$k{1}:="C"
$k{2}:="ST"
$k{3}:="L"
$k{4}:="O"
$k{5}:="O"
$k{6}:="CN"
$k{7}:="emailAddress"

$v{1}:="JP"
$v{2}:="Tokyo"
$v{3}:="Setagaya"
$v{4}:="Miyako"
$v{5}:="Me"
$v{6}:="127.0.0.1"
$v{7}:="keisuke.miyako@4d.com"

MAKE CERTIFICATE (SHA256;2048;365;$k;$v;$req;$cert;$pubkey;$privkey)

WEB STOP SERVER

TEXT TO DOCUMENT(Get 4D folder(Database folder)+"req.csr";$req;"us-ascii";Document with CRLF)
TEXT TO DOCUMENT(Get 4D folder(Database folder)+"cert.pem";$cert;"us-ascii";Document with CRLF)
TEXT TO DOCUMENT(Get 4D folder(Database folder)+"key.pem";$privkey;"us-ascii";Document with CRLF)

WEB START SERVER

OPEN URL("https://127.0.0.1")
```

The example writes `cert.pem` and `key.pem` into the database folder because that is where 4D's web server looks for them. Browsers still warn about a self-signed certificate (see the note on Subject Alternative Name above).

Illustrative variation: create only a signing request to send to a certificate authority, and check the result.

```4d
ARRAY TEXT($k;0)
ARRAY TEXT($v;0)
APPEND TO ARRAY($k;"CN")
APPEND TO ARRAY($v;"www.example.com")
APPEND TO ARRAY($k;"O")
APPEND TO ARRAY($v;"Example Ltd")

MAKE CERTIFICATE (SHA256;3072;1;$k;$v;$req;$cert;$pubkey;$privkey)

If (Length($req)=0)
	ALERT("Key or request generation failed.")
End if
```

---

## CERTIFICATE TO TEXT

### Syntax

```4d
CERTIFICATE TO TEXT (certificate ; text)
```

| Parameter | Type | Description |
|---|---|---|
| `certificate` | Text | → Certificate in PEM format (a `-----BEGIN CERTIFICATE-----` block), or the raw DER content |
| `text` | Text | ← The printout of `openssl x509 -noout -text` |
| Result | — | None: the text is returned in `text` |

### Description

`CERTIFICATE TO TEXT` decodes the certificate and returns the report that `openssl x509 -in cert.pem -noout -text` prints: version, serial number, signature algorithm, issuer, validity, subject, public key information, the X.509v3 extensions (Subject Alternative Name, basic constraints, key usage, …) and the signature value.

- The output is **not** translated or reformatted by the plugin: it is the same text OpenSSL 3.5.9 produces, including the alignment and the hexadecimal dumps. One difference from certificates dumped by *newer* OpenSSL versions (4.x): the public key and the signature are laid out as OpenSSL 3 lays them out.
- PEM input is detected by the `-----BEGIN CERTIFICATE-----` header. Anything else is parsed as DER (binary), so text that holds the certificate's bytes without the PEM armor also works; PEM text is the normal case, because 4D `Text` is Unicode.
- The certificate is only decoded, not validated: an expired certificate, a self-signed one or one with a broken chain still produces the full report. Checking the signature, the chain or the host name is up to you (or to 4D, for the web server).
- If `certificate` holds no X.509 certificate (empty text, random text, a private key, a CSR, …), `text` is returned empty.

### Example

```4d
var $cert; $text : Text

$cert:=[Certificates]certificate  // PEM text

CERTIFICATE TO TEXT($cert; $text)

If (Length($text)=0)
	ALERT("The stored certificate can't be decoded.")
Else
	TEXT TO DOCUMENT(Get 4D folder(Database folder)+"certificate.txt"; $text; "us-ascii"; Document with LF)
End if
```

To inspect a `.p12` file without writing it to disk, extract the certificate first:

```4d
DOCUMENT TO BLOB($path; $pfx)
P12 TO PEM($pfx; $password; $cert; $key)
CERTIFICATE TO TEXT($cert; $text)
```

The report is meant for reading, logging and support. Parse it only as a last resort (the layout is OpenSSL's, not the plugin's); use [PARSE CERTIFICATE](#parse-certificate) to read individual values.

---

## PARSE CERTIFICATE

### Syntax

```4d
PARSE CERTIFICATE (certificate ; names ; values)
```

| Parameter | Type | Description |
|---|---|---|
| `certificate` | Text | → Certificate in PEM format, or the raw DER content |
| `names` | Text array | ← Field names, in the order of the table below |
| `values` | Text array | ← Field values, in the same order as `names` |
| Result | — | None: the results are returned in the two arrays |

### Description

`PARSE CERTIFICATE` decodes the certificate and fills the two arrays with 13 parallel name/value pairs. Both arrays always have 13 elements (element 0 is unused, as usual in 4D), and both are resized to that size: any previous contents are replaced.

| Element | `names` | `values` | Example |
|---|---|---|---|
| 1 | `version` | X.509 version, without the leading `v` | `3` |
| 2 | `serial` | Serial number, uppercase hexadecimal with no leading zeros | `D02174B20182B956` |
| 3 | `subject` | Subject, in OpenSSL's one-line format | `C=US, ST=Ohio, O=Lucas County Coroners Office, CN=devpress.lcco.co.lucas.oh.us` |
| 4 | `issuer` | Issuer, in the same format | `C=US, ST=Ohio, O=Lucas County Coroners Office, CN=devpress.lcco.co.lucas.oh.us` |
| 5 | `emailAddress` | `emailAddress` of the subject; empty if there is none | `admin@lcco.co.lucas.oh.us` |
| 6 | `notBefore` | Start of the validity period | `Mar  5 17:34:03 2021 GMT` |
| 7 | `notAfter` | End of the validity period | `Mar  3 17:34:03 2031 GMT` |
| 8 | `signatureAlgorithm` | Signature algorithm of the certificate | `sha256WithRSAEncryption` |
| 9 | `subjectAltName` | Subject Alternative Name entries, comma separated; empty if the extension is absent | `DNS:example.com, IP Address:127.0.0.1, email:foo@example.com, URI:https://example.com/x` |
| 10 | `publicKey` | Public key in PEM format (`-----BEGIN PUBLIC KEY-----`, SubjectPublicKeyInfo) | — |
| 11 | `modulus` | RSA modulus, uppercase hexadecimal; empty for EC, Ed25519 and other non-RSA keys | `D02174B2…` |
| 12 | `fingerprintSHA1` | SHA-1 fingerprint of the DER certificate, uppercase, colon separated | `AD:97:61:73:…` |
| 13 | `fingerprintSHA256` | SHA-256 fingerprint, same format | `96:55:2A:77:…` |

Details worth knowing:

- **Formats follow OpenSSL**, so the values compare directly with the `openssl x509` command line: `-serial`, `-subject`, `-issuer`, `-startdate`, `-enddate`, `-pubkey`, `-modulus`, `-fingerprint -sha1` / `-sha256`. `subjectAltName` is the one-line form that appears in the `-text` report, after `X509v3 Subject Alternative Name`.
- **Subject and issuer** use the `C=US, ST=Ohio, CN=…` layout (`XN_FLAG_ONELINE`-style, no spaces around `=`), the default of the `openssl x509` command. Non-ASCII values (Japanese, accented names, …) are returned as UTF-8 `Text`.
- **`version`** is the human version (`3`), not the raw ASN.1 value (`2`).
- **Fingerprints** are computed on the DER encoding, as `openssl x509 -fingerprint` does; `SHA1` here is not a signature algorithm, only the classic way of identifying a certificate.
- **`publicKey`** is the SubjectPublicKeyInfo (`-----BEGIN PUBLIC KEY-----`) for every key type, not the PKCS#1 `-----BEGIN RSA PUBLIC KEY-----` form that [MAKE CERTIFICATE](#make-certificate) returns.
- **Empty values are not errors.** `emailAddress` is empty when the subject has no `emailAddress` field; `subjectAltName` is empty when the certificate has no such extension; `modulus` is empty for non-RSA keys.
- If `certificate` holds no X.509 certificate (empty text, random text, a private key, a CSR, …), both arrays are emptied (0 elements).
- Like [CERTIFICATE TO TEXT](#certificate-to-text), the command only decodes; it does not check the dates, the signature or the chain.

### Example

```4d
var $cert; $subject; $serial; $end : Text
ARRAY TEXT($names; 0)
ARRAY TEXT($values; 0)

$cert:=[Certificates]certificate

PARSE CERTIFICATE($cert; $names; $values)

If (Size of array($names)=0)
	ALERT("The stored certificate can't be decoded.")
Else
	$subject:=$values{Find in array($names; "subject")}
	$serial:=$values{Find in array($names; "serial")}
	$end:=$values{Find in array($names; "notAfter")}
	ALERT("Subject: "+$subject+"\rSerial: "+$serial+"\rValid until: "+$end)
End if
```

Or loop over everything:

```4d
PARSE CERTIFICATE($cert; $names; $values)

For ($i; 1; Size of array($names))
	TRACE  // name: $names{$i}, value: $values{$i}
End for
```

---

## Error handling & troubleshooting

- **All outputs empty after [P12 TO PEM](#p12-to-pem)**: the password is wrong or the BLOB is not PKCS#12 data. The command can't tell you which.
- **Certificate returned but `privateKey` empty**: the PKCS#12 file holds no private key (with `2.0.0`, also: the key is not RSA).
- **All outputs empty after [MAKE CERTIFICATE](#make-certificate)**: key generation failed, most likely because `length` is too small or above 16384.
- **Request and certificate have an empty subject**: `keys` and `values` don't have the same number of elements, or every pair has an empty key or value.
- **A subject field is missing**: OpenSSL didn't recognise its name, or its key or value was empty. Use names such as `C`, `ST`, `L`, `O`, `OU`, `CN`, `emailAddress`.
- **Garbled accented characters in the subject**: you are using `2.0.0` or older, which passed values as ASCII. Later builds store them as UTF-8.
- **Browser rejects the self-signed certificate even after you trust it**: the certificate has no Subject Alternative Name extension. Use another tool if you need a browser-trusted development certificate.
- **Empty text after [CERTIFICATE TO TEXT](#certificate-to-text)**, or **no elements after [PARSE CERTIFICATE](#parse-certificate)**: the input is not an X.509 certificate. That includes an empty text, a private key, a certificate signing request, a `.p12` file passed directly (use [P12 TO PEM](#p12-to-pem) first) and text whose encoding changed the PEM header.
- **A parsed value is empty although the certificate has it**: only the 13 fields listed above are returned. Values that live inside an extension the command doesn't know (key usage, extended key usage, CRL distribution points, …) are only visible in the [CERTIFICATE TO TEXT](#certificate-to-text) report.
- **`modulus` is empty**: the key is not RSA (EC, Ed25519, …); those keys have no modulus. `publicKey` and the fingerprints are still returned.
- **The private key is readable by anyone who gets the text**: the commands that return it do so unencrypted. Store it with restricted access.
- **Plugin not loaded on Apple silicon**: the `2.0.0` release is Intel-only; use a later release, or run 4D under Rosetta.

---

## Quick reference

```4d
// PKCS#12 -> PEM
DOCUMENT TO BLOB($path; $pfx)
P12 TO PEM($pfx; $password; $certPEM; $keyPEM)

// new key pair + CSR + self-signed certificate
ARRAY TEXT($k;0)
ARRAY TEXT($v;0)
APPEND TO ARRAY($k;"CN")
APPEND TO ARRAY($v;"127.0.0.1")
MAKE CERTIFICATE(SHA256; 2048; 365; $k; $v; $csr; $certPEM; $pubPEM; $keyPEM)

// certificate -> `openssl x509 -noout -text` report
CERTIFICATE TO TEXT($certPEM; $text)

// certificate -> name/value arrays
ARRAY TEXT($names; 0)
ARRAY TEXT($values; 0)
PARSE CERTIFICATE($certPEM; $names; $values)
```
