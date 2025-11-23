
"""
Demo script: embed a secret WAV into a carrier WAV, then extract and verify round-trip.
Usage: python demo_audio_roundtrip.py carrier.wav secret.wav
"""
import sys
from steg_utils import embed_audio_lsb, extract_audio_lsb, estimate_audio_capacity
from steg_utils import PayloadManager, ECCManager, CryptoManager
def main():
    if len(sys.argv) < 3:
        print("Usage: python demo_audio_roundtrip.py carrier.wav secret.wav")
        return
    carrier = sys.argv[1]
    secret = sys.argv[2]
    with open(carrier,"rb") as f:
        carrier_bytes = f.read()
    with open(secret,"rb") as f:
        secret_bytes = f.read()
    print("Carrier capacity:", estimate_audio_capacity(carrier_bytes))
    # pack secret (no encryption for demo)
    pm = PayloadManager()
    packed = pm.pack("secret.wav", secret_bytes, encrypted=False, ecc_parity=0)
    # embed
    stego = embed_audio_lsb(carrier_bytes, packed)
    open("stego_demo.wav","wb").write(stego)
    print("Wrote stego_demo.wav")
    # extract
    extracted_packed = extract_audio_lsb(stego)
    fname, payload, enc, ecc = pm.unpack(extracted_packed)
    open("extracted_"+fname,"wb").write(payload)
    print("Wrote extracted_"+fname)
    if payload == secret_bytes:
        print("Round-trip OK: extracted payload equals original secret.")
    else:
        print("Round-trip FAILED: mismatch.")
if __name__ == '__main__':
    main()
