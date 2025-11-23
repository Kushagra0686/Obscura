# steg_utils.py
"""
OOP-based helpers for Steganography app.

Provides:
 - CryptoManager: AES-GCM password-based encryption
 - ECCManager: Reed–Solomon ECC wrappers
 - PayloadManager: packing/unpacking of payload + metadata
 - StegoEngine: LSB embedding/extraction into RGB images
 - Utility bit helpers

Extension points are clearly marked with `# === Feature Extension Point ... ===`
"""

from PIL import Image
import struct
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Protocol.KDF import PBKDF2

from reedsolo import RSCodec, ReedSolomonError

MAGIC = b"STEG"  # 4 bytes

# ---------------- Bit helpers ----------------
def bytes_to_bits(b: bytes) -> str:
    return "".join(f"{byte:08b}" for byte in b)

def bits_to_bytes(bitstr: str) -> bytes:
    n = len(bitstr)
    if n % 8 != 0:
        bitstr = bitstr + "0" * (8 - (n % 8))
    return bytes(int(bitstr[i:i+8], 2) for i in range(0, len(bitstr), 8))

# ---------------- CryptoManager ----------------
class CryptoManager:
    """
    Handles encryption / decryption.

    Current implementation: AES-256-GCM with PBKDF2-derived key.
    """

    def __init__(self, kdf_iterations: int = 200_000):
        self.kdf_iterations = kdf_iterations

    def encrypt(self, data: bytes, password: str) -> bytes:
        """
        Returns: salt(16) | nonce(16) | tag(16) | ciphertext(...)
        """
        salt = get_random_bytes(16)
        key = PBKDF2(password, salt, dkLen=32, count=self.kdf_iterations)
        cipher = AES.new(key, AES.MODE_GCM)
        ciphertext, tag = cipher.encrypt_and_digest(data)
        return salt + cipher.nonce + tag + ciphertext

    def decrypt(self, enc_data: bytes, password: str) -> bytes:
        if len(enc_data) < 48:
            raise ValueError("Encrypted data too short")
        salt = enc_data[:16]
        nonce = enc_data[16:32]
        tag = enc_data[32:48]
        ciphertext = enc_data[48:]
        key = PBKDF2(password, salt, dkLen=32, count=self.kdf_iterations)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        return cipher.decrypt_and_verify(ciphertext, tag)

    # === Feature Extension Point: Add new encryption algorithms here ===
    # Example: add methods for RSA, ChaCha20-Poly1305, or integrate external KMS.

# ---------------- ECCManager ----------------
class ECCManager:
    """
    Reed–Solomon ECC manager.

    Uses reedsolo.RSCodec under the hood. parity_symbols = number of parity bytes.
    """

    def add_ecc(self, data: bytes, parity_symbols: int) -> bytes:
        if parity_symbols <= 0:
            return data
        rsc = RSCodec(parity_symbols)
        return rsc.encode(data)

    def remove_ecc(self, data_with_parity: bytes, parity_symbols: int) -> bytes:
        if parity_symbols <= 0:
            return data_with_parity
        rsc = RSCodec(parity_symbols)
        decoded = rsc.decode(data_with_parity)
        # Some versions return (message, ecc), some return message only
        if isinstance(decoded, (tuple, list)):
            return bytes(decoded[0])
        return bytes(decoded)

    # === Feature Extension Point: Add alternative ECC schemes here ===
    # Example: convolutional codes, LDPC, or wrappers for other libraries.

# ---------------- PayloadManager ----------------
class PayloadManager:
    """
    Packs/unpacks payload with a small header:
    Header layout (bytes):
      4 bytes MAGIC | 4 bytes payload_len | 2 bytes filename_len |
      1 byte encrypted_flag (0/1) | 2 bytes ecc_parity_symbols (unsigned short)
    => total header = 13 bytes
    """

    HEADER_LEN = 13

    def pack(self, filename: str, payload_bytes: bytes, encrypted: bool, ecc_parity: int) -> bytes:
        filename_bytes = filename.encode("utf-8")
        if len(filename_bytes) > 65535:
            raise ValueError("Filename too long")
        header = (
            MAGIC
            + struct.pack(">I", len(payload_bytes))
            + struct.pack(">H", len(filename_bytes))
            + (b"\x01" if encrypted else b"\x00")
            + struct.pack(">H", ecc_parity)
        )
        return header + filename_bytes + payload_bytes

    def unpack(self, data: bytes):
        if len(data) < self.HEADER_LEN:
            raise ValueError("Data too short for header")
        if data[:4] != MAGIC:
            raise ValueError("No STEG payload found (magic mismatch)")
        payload_len = struct.unpack(">I", data[4:8])[0]
        filename_len = struct.unpack(">H", data[8:10])[0]
        encrypted_flag = data[10] == 1
        ecc_parity = struct.unpack(">H", data[11:13])[0]
        expected_total = 13 + filename_len + payload_len
        if len(data) < expected_total:
            raise ValueError("Incomplete payload / header indicates more data than present")
        filename = data[13:13+filename_len].decode("utf-8", errors="replace")
        payload = data[13+filename_len:13+filename_len+payload_len]
        return filename, payload, encrypted_flag, ecc_parity

# ---------------- StegoEngine ----------------
class StegoEngine:
    """
    Handles LSB embedding/extraction into RGB images.

    Uses 1 LSB per color channel (R, G, B) => 3 bits per pixel.
    """

    def __init__(self):
        self.payload_mgr = PayloadManager()

    def capacity_bits(self, img: Image.Image) -> int:
        w, h = img.size
        return w * h * 3

    def embed_bytes_into_image(self, img: Image.Image, data_bytes: bytes, progress_callback=None) -> Image.Image:
        """
        Embed data_bytes into the LSBs of an RGB image. Progress callback accepts fraction 0..1.
        """
        img_rgb = img.convert("RGB")
        w, h = img_rgb.size
        capacity = self.capacity_bits(img_rgb)
        needed = len(data_bytes) * 8
        if needed > capacity:
            raise ValueError(f"Payload too large ({needed} bits) for image capacity ({capacity} bits)")

        bits = bytes_to_bits(data_bytes)
        pixels = list(img_rgb.getdata())
        new_pixels = []
        bit_idx = 0
        total_bits = len(bits)

        for i, (r, g, b) in enumerate(pixels):
            r_new, g_new, b_new = r, g, b
            # R channel
            if bit_idx < total_bits:
                bit = int(bits[bit_idx])
                r_new = (r & ~1) | bit
                bit_idx += 1
            # G channel
            if bit_idx < total_bits:
                bit = int(bits[bit_idx])
                g_new = (g & ~1) | bit
                bit_idx += 1
            # B channel
            if bit_idx < total_bits:
                bit = int(bits[bit_idx])
                b_new = (b & ~1) | bit
                bit_idx += 1

            new_pixels.append((r_new, g_new, b_new))
            # Update progress occasionally
            if progress_callback and (i % 5000 == 0):
                progress_callback(min(bit_idx / total_bits, 1.0))

        out = Image.new("RGB", (w, h))
        out.putdata(new_pixels)
        if progress_callback:
            progress_callback(1.0)
        return out

    def extract_bytes_from_image(self, img: Image.Image, progress_callback=None) -> bytes:
        """
        Extract raw bytes from the LSBs. Returns raw byte array beginning with our header.
        """
        img_rgb = img.convert("RGB")
        pixels = list(img_rgb.getdata())
        bits = []
        total = len(pixels)
        for i, (r, g, b) in enumerate(pixels):
            bits.append(str(r & 1))
            bits.append(str(g & 1))
            bits.append(str(b & 1))
            if progress_callback and (i % 5000 == 0):
                progress_callback(min(i / total, 1.0))

        bitstr = "".join(bits)
        # read header (13 bytes) to determine how much to extract
        header_bits = bitstr[:PayloadManager.HEADER_LEN * 8]
        header_bytes = bits_to_bytes(header_bits)
        if len(header_bytes) < PayloadManager.HEADER_LEN or header_bytes[:4] != MAGIC:
            raise ValueError("No valid STEG header found (image likely does not contain payload)")

        payload_len = struct.unpack(">I", header_bytes[4:8])[0]
        filename_len = struct.unpack(">H", header_bytes[8:10])[0]
        ecc_parity = struct.unpack(">H", header_bytes[11:13])[0]
        total_bytes = PayloadManager.HEADER_LEN + filename_len + payload_len
        total_bits = total_bytes * 8
        if len(bitstr) < total_bits:
            raise ValueError("Image does not contain full payload (incomplete)")

        all_bits = bitstr[:total_bits]
        if progress_callback:
            progress_callback(1.0)
        return bits_to_bytes(all_bits)

    


def estimate_audio_capacity(carrier_wav_bytes: bytes) -> dict:
    """
    Estimate embedding capacity (in bytes) for a given WAV carrier.
    Returns dict with keys: total_samples, available_bits, max_payload_bytes (approx).
    """
    import wave
    import numpy as np
    from io import BytesIO
    with wave.open(BytesIO(carrier_wav_bytes), 'rb') as wf:
        n_channels, sampwidth, framerate, n_frames, comptype, compname = wf.getparams()
        frames = wf.readframes(n_frames)
    # samples count equals number of sample values (interleaved channels)
    dtype = np.uint8 if sampwidth == 1 else np.int16
    audio = np.frombuffer(frames, dtype=dtype)
    total_samples = audio.size
    # reserve 32 bits for payload length header
    available_bits = total_samples - 32
    if available_bits < 0:
        available_bits = 0
    max_payload_bytes = available_bits // 8
    return {"total_samples": int(total_samples), "available_bits": int(available_bits), "max_payload_bytes": int(max_payload_bytes)}
# ---------------- Audio LSB Steganography ----------------
import wave
import numpy as np
from io import BytesIO
import base64

def _bytes_to_bitstr(b: bytes) -> str:
    return ''.join(f"{byte:08b}" for byte in b)

def _bitstr_to_bytes(s: str) -> bytes:
    return bytes(int(s[i:i+8], 2) for i in range(0, len(s), 8))

def embed_audio_lsb(carrier_bytes: bytes, payload_bytes: bytes) -> bytes:
    import io, wave, struct, math

    carrier = io.BytesIO(carrier_bytes)
    w = wave.open(carrier, "rb")
    params = w.getparams()
    sampwidth = params.sampwidth
    n_frames = params.nframes
    n_channels = params.nchannels
    frames = w.readframes(n_frames)
    w.close()

    if sampwidth not in (1, 2):
        raise ValueError("Only 8-bit or 16-bit PCM WAV supported.")

    fmt = {1: "B", 2: "h"}[sampwidth]
    total_samples = n_frames * n_channels
    samples = list(struct.unpack("<" + fmt * total_samples, frames))

    # Calculate capacity
    payload_bits = len(payload_bytes) * 8
    needed_bits = 40 + payload_bits  # 8 + 32 + payload

    # Choose LSB count
    min_lsb = math.ceil(needed_bits / total_samples)
    if min_lsb > 4:
        raise ValueError(
            f"Payload too large. Needs {min_lsb} LSBs per sample; max 4."
        )
    bits_per_sample = max(1, min_lsb)

    # ---------------------------------------
    # Build bitstreams
    # ---------------------------------------
    header_bps = f"{bits_per_sample:08b}"  # ALWAYS 8 bits
    header_len = f"{payload_bits:032b}"    # 32 bits

    payload_bits_str = "".join(f"{b:08b}" for b in payload_bytes)

    # ---------------------------------------
    # 1) WRITE bits_per_sample using 1 LSB
    # ---------------------------------------
    idx = 0
    for i in range(8):
        if i >= total_samples:
            raise ValueError("Carrier too small.")

        bit = header_bps[i]
        samples[i] = (samples[i] & ~1) | int(bit)

    idx = 8

    # ---------------------------------------
    # 2) WRITE payload length using bits_per_sample LSBs
    # ---------------------------------------
    mask = (1 << bits_per_sample) - 1
    stream = header_len + payload_bits_str
    ptr = 0

    for i in range(8, total_samples):
        if ptr >= len(stream):
            break

        chunk = stream[ptr:ptr + bits_per_sample]
        chunk = chunk.ljust(bits_per_sample, "0")
        ptr += bits_per_sample

        samples[i] = (samples[i] & ~mask) | int(chunk, 2)

    if ptr < len(stream):
        raise ValueError("Carrier WAV too small for this payload.")

    # ---------------------------------------
    # Pack back into WAV
    # ---------------------------------------
    out_frames = struct.pack("<" + fmt * total_samples, *samples)
    out_io = io.BytesIO()
    w2 = wave.open(out_io, "wb")
    w2.setparams(params)
    w2.writeframes(out_frames)
    w2.close()

    return out_io.getvalue()



def extract_audio_lsb(stego_bytes: bytes) -> bytes:
    import io, wave, struct

    stego = io.BytesIO(stego_bytes)
    w = wave.open(stego, "rb")
    params = w.getparams()
    sampwidth = params.sampwidth
    n_frames = params.nframes
    n_channels = params.nchannels
    frames = w.readframes(n_frames)
    w.close()

    fmt = {1: "B", 2: "h"}[sampwidth]
    total_samples = n_frames * n_channels
    samples = struct.unpack("<" + fmt * total_samples, frames)

    # first 8 bits: bits_per_sample stored with 1 LSB
    first_bits = ''.join(str(samples[i] & 1) for i in range(8))
    bits_per_sample = int(first_bits, 2)

    mask = (1 << bits_per_sample) - 1

    # next 32 bits: payload length
    bitstream = ""
    idx = 8
    for i in range(8, total_samples):
        part = samples[i] & mask
        bitstream += f"{part:0{bits_per_sample}b}"
        if len(bitstream) >= 32:
            break

    payload_len_bits = int(bitstream[:32], 2)

    collected = ""
    start = i + 1
    for s in samples[start:]:
        collected += f"{s & mask:0{bits_per_sample}b}"
        if len(collected) >= payload_len_bits:
            break

    collected = collected[:payload_len_bits]

    out = bytearray()
    for j in range(0, len(collected), 8):
        out.append(int(collected[j:j+8], 2))

    return bytes(out)


# === Feature Extension Point: Add new embedding algorithms here ===
    # Examples:
    # - DCT/transform-domain embedding (resilient to PNG->JPEG transformations)
    # - Audio/video steganography
    # - Adaptive LSB using noise-levels
