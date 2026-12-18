# Install the NYXARA certificate in browsers

When the installer creates a self-signed TLS certificate, browsers show a warning until they trust
it. Download the certificate from the console (**Defense & zero trust → CA certificate**) or from
`https://<server>:9999/nyx4r4-ca.crt`. The file name is `nyx4r4-ca.crt`.

Only install a certificate that you downloaded from your own server. Check the SHA-256 fingerprint
shown in the console against the file if you need to be sure.

## Chrome and Edge

- **Windows**: run `certmgr.msc`, open *Trusted Root Certification Authorities → Certificates*,
  right-click *Import*, choose `nyx4r4-ca.crt`, and finish the wizard. Restart the browser.
- **Linux**: open `chrome://settings/certificates` (or `edge://settings/certificates`), choose
  *Authorities → Import*, select the file, and tick *Trust this certificate for identifying
  websites*.
- **macOS**: open *Keychain Access*, select *System*, add the file, open the certificate, expand
  *Trust*, and set *When using this certificate* to *Always Trust*.

## Firefox

*Settings → Privacy & Security → Certificates → View Certificates → Authorities → Import*, select
`nyx4r4-ca.crt`, and tick *Trust this CA to identify websites*.

## Command line (system trust)

- **Windows (admin)**: `certutil -addstore -f Root nyx4r4-ca.crt`
- **macOS**:
  `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain nyx4r4-ca.crt`
- **Debian / Ubuntu**:
  `sudo cp nyx4r4-ca.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates`
- **Fedora / RHEL**:
  `sudo cp nyx4r4-ca.crt /etc/pki/ca-trust/source/anchors/ && sudo update-ca-trust`
- **Arch**: `sudo trust anchor --store nyx4r4-ca.crt`

## Android

Copy the file to the device, then *Settings → Security → Encryption & credentials → Install a
certificate → CA certificate*. Android shows a notice for user-installed certificates. Some apps
ignore user certificates unless the device is managed.

## iOS / iPadOS

Download the file in Safari, allow the profile, then *Settings → General → About → Certificate
Trust Settings* and enable full trust. For managed devices, send the certificate in a signed
configuration profile.

## Notes

- The certificate is public data. Keep the private key (`nyx4r4.key`) only on the server.
- For production sites, use a certificate from a public CA or your organization's internal CA.
- Browser trust does not fix an IP mismatch. Use the hostname on the certificate or add a DNS
  name and re-run the installer.
