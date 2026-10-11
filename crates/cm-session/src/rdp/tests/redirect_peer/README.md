# Disposable RDP peer TLS identity

The certificate and PKCS#8 key are a fixed, public test-only identity for the
loopback scripted peer in `../redirect_peer.rs`. They are not operational
ConMan credentials. The test supplies an explicit fixture certificate verifier
and never connects to an external destination.
