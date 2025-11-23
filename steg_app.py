# steg_app.py (cleaned final)
import streamlit as st
from PIL import Image
import io


import numpy as np

from steg_utils import (
    CryptoManager, ECCManager, StegoEngine, PayloadManager, ReedSolomonError
)

import base64


class StegoAppUI:
    """Streamlit UI controller that uses OOP utilities for logic."""

    def __init__(self):
        st.set_page_config(page_title="Stego + AES + ECC", layout="wide")
        self.crypto = CryptoManager()
        self.ecc = ECCManager()
        self.stego = StegoEngine()
        self.payload_mgr = PayloadManager()
        
        # Initialize session_state keys to avoid key errors
        if "stego_bytes" not in st.session_state:
            st.session_state["stego_bytes"] = None
        if "stego_preview" not in st.session_state:
            st.session_state["stego_preview"] = None
        if "audio_carrier" not in st.session_state:
            st.session_state["audio_carrier"] = None
        if "webrtc_audio" not in st.session_state:
            st.session_state["webrtc_audio"] = None

    def run(self):
        st.title("Steganography Suite")

        # Top explanatory text
        st.markdown("""
        This project implements a secure multimedia steganography system that integrates encryption and error-correction to enhance data confidentiality and robustness. The system supports both image-based and audio-based steganography using LSB modification, combined with AES-256 encryption to protect payloads before embedding.
                    
        To further improve reliability, Reed-Solomon error-correction coding is applied, enabling successful extraction even if the stego medium undergoes partial degradation. A streamlined Streamlit interface guides users through data input, encryption, encoding, decoding, and file export, ensuring usability and transparency.
        """)

        tab1, tab2 = st.tabs(["🖼 Image Steganography", "🎵 Audio Steganography"])

        with tab1:
            sub_enc, sub_dec = st.tabs(["Encode (Image)", "Decode (Image)"])
            with sub_enc:
                self.encode_section()

                st.write("---")
                st.subheader("Sample cover image")
                try:
                    sample = Image.open("Sample_Image.jpg")
                    st.image(sample, caption="Sample Cover Image", use_container_width=True)

                    with open("Sample_Image.jpg", "rb") as f:
                        st.download_button(
                            "Download sample_cover.png",
                            data=f.read(),
                            file_name="sample_cover.png",
                            mime="image/png"
                        )
                except Exception:
                    st.warning("⚠️ Could not load Sample_Image.jpg. Make sure it exists in the project directory.")

            with sub_dec:
                self.decode_section()

        with tab2:
           
            st.header("Audio Steganography")

            tab1, tab2 = st.tabs(["Embed", "Extract"])

            # ------------------ EMBED TAB ------------------
            with tab1:
                st.subheader("Embed Data into Audio")

                carrier_file = st.file_uploader("Upload carrier WAV file", type=["wav"])

                data_type = st.selectbox(
                    "Select data type to hide",
                    ["Text", "File", "Audio File"]
                )

                if data_type == "Text":
                    text_msg = st.text_area("Enter text to hide")
                    if text_msg:
                        payload_bytes = text_msg.encode()

                elif data_type == "File":
                    hidden_file = st.file_uploader("Upload file to hide")
                    if hidden_file:
                        file_bytes = hidden_file.read()
                        filename = hidden_file.name
                        payload_bytes = filename.encode() + b"<<FILE>>" + file_bytes

                else:  # Audio File
                    audio_to_hide = st.file_uploader("Upload audio file to hide", type=["wav", "mp3"])
                    if audio_to_hide:
                        payload_bytes = audio_to_hide.read()

                if carrier_file and st.button("Embed"):
                    carrier_bytes = carrier_file.read()
                    from steg_utils import embed_audio_lsb
                    try:
                        stego_bytes = embed_audio_lsb(carrier_bytes, payload_bytes)
                        st.success("Embedding successful!")
                        st.download_button("Download Stego Audio", stego_bytes, "stego_audio.wav")
                    except Exception as e:
                        st.error(f"Error: {e}")

            # ------------------ EXTRACT TAB ------------------
            with tab2:
                st.subheader("Extract Data from Audio")

                stego_file = st.file_uploader("Upload stego WAV file", type=["wav"])

                if stego_file and st.button("Extract"):
                    stego_bytes = stego_file.read()
                    from steg_utils import extract_audio_lsb
                    try:
                        payload = extract_audio_lsb(stego_bytes)

                        # smart decode
                        if b"<<FILE>>" in payload:
                            name, content = payload.split(b"<<FILE>>", 1)
                            st.success("Extracted file:")
                            st.download_button(name.decode(), content, name.decode())
                        else:
                            try:
                                text = payload.decode()
                                st.text_area("Extracted Text", text)
                            except:
                                st.audio(payload)
                                st.success("Extracted audio file:")
                                st.download_button("extracted_audio.wav", payload)
                    except Exception as e:
                        st.error(f"Error: {e}")


        st.write("---")
        

    def encode_section(self):
        st.header("Encode (Hide)")
        cover = st.file_uploader("Cover image (drag & drop)", type=["png", "jpg", "jpeg", "bmp"], key="cover")
        hide_type = st.radio("Hide:", ["Text", "File"], key="hide_type")
        secret_bytes = b""
        filename = ""

        if hide_type == "Text":
            txt = st.text_area("Message to hide", height=150)
            filename = st.text_input("Filename to store inside image", value="secret.txt")
            if txt:
                secret_bytes = txt.encode("utf-8")
        else:
            uploaded = st.file_uploader("Secret file to hide", key="secret_file")
            if uploaded:
                secret_bytes = uploaded.read()
                filename = uploaded.name or "secret.bin"

        password = st.text_input("Password (optional — AES-GCM)", type="password")
        st.write("ECC (optional): Reed–Solomon parity bytes increase redundancy and resilience. More parity = more robustness but larger payload.")
        ecc_enabled = st.checkbox("Enable Reed–Solomon ECC", value=False)
        ecc_parity = st.number_input("Parity bytes (e.g. 16 or 32). Must be even integer >=0", min_value=0, max_value=65535, value=32, step=2)

        encode_btn = st.button("Encode")

        if encode_btn:
            if cover is None:
                st.error("Please upload a cover image.")
                return
            if not secret_bytes:
                st.warning("📌 Please type a message or upload a file to hide.")
                return

            try:
                img = Image.open(cover)
            except Exception:
                st.error("⚠️ The selected cover image could not be opened. Please upload a valid PNG or JPG file.")
                return

            # optionally encrypt
            encrypted_flag = False
            payload = secret_bytes
            if password:
                try:
                    payload = self.crypto.encrypt(payload, password)
                    encrypted_flag = True
                except Exception:
                    st.error("⚠️ Unable to encrypt the data. Please check your password and try again.")
                    return

            # optionally add ECC (after encryption)
            parity = int(ecc_parity) if ecc_enabled else 0
            if parity > 0:
                try:
                    payload_with_ecc = self.ecc.add_ecc(payload, parity)
                except Exception:
                    st.error("⚠️ Error adding ECC. Try reducing ECC level or using a smaller file.")
                    return
            else:
                payload_with_ecc = payload

            # pack payload
            try:
                packed = self.payload_mgr.pack(filename or "secret.bin", payload_with_ecc, encrypted_flag, parity)
            except Exception:
                st.error("Packing payload failed")
                return

            cap = self.stego.capacity_bits(img) // 8
            st.info(f"Image capacity: {cap} bytes. Payload size: {len(packed)} bytes.")
            if len(packed) > cap:
                st.error("Payload too large for this cover image. Try a larger image or reduce payload/ECC.")
                return

            prog = st.progress(0.0)
            try:
                out_img = self.stego.embed_bytes_into_image(img, packed, progress_callback=prog.progress)
            except Exception:
                st.error("⚠️ Unable to hide data. The cover image may be too small for the chosen content.")
                return

            # Save image into session state to persist after rerun
            buf = io.BytesIO()
            out_img.save(buf, format="PNG")
            buf.seek(0)
            st.session_state["stego_bytes"] = buf.getvalue()
            st.session_state["stego_preview"] = out_img

        # Always render download section if we have generated image
        if st.session_state.get("stego_bytes"):
            st.success("Stego image created.")
            st.image(st.session_state["stego_preview"], caption="Stego preview", use_container_width=True)

            output_name = st.text_input("Output filename (with .png)", value="stego.png", key="output_name")
            st.download_button(
                "Download stego image",
                data=st.session_state["stego_bytes"],
                file_name=output_name if output_name.strip() else "stego.png",
                mime="image/png"
            )
            st.write("")


    def decode_section(self):
        st.header("Decode (Recover)")
        stego_file = st.file_uploader("Stego image (drag & drop)", type=["png", "jpg", "jpeg", "bmp"], key="stego_img")
        pwd = st.text_input("Password (if used)", type="password", key="pwd_decode")
        decode_btn = st.button("Decode")

        if decode_btn:
            if not stego_file:
                st.error("Please upload a stego image.")
                return

            try:
                img = Image.open(stego_file)
            except Exception:
                st.error("⚠️ Unable to open the image (Image may be corrupted). Please upload a valid PNG stego image.")
                return

            prog = st.progress(0.0)
            try:
                raw = self.stego.extract_bytes_from_image(img, progress_callback=prog.progress)
            except Exception:
                st.error("⚠️ No hidden data found in this image or the image is corrupted.")
                return

            try:
                filename, payload_with_ecc, encrypted_flag, parity = self.payload_mgr.unpack(raw)
            except Exception:
                st.error("⚠️ The hidden data appears invalid or incomplete.")
                return

            # if ECC present, try to correct
            if parity and parity > 0:
                try:
                    payload = self.ecc.remove_ecc(payload_with_ecc, parity)
                    st.success(f"ECC applied: parity={parity} bytes. Decoding/correction succeeded.")
                except ReedSolomonError:
                    st.error("Reed–Solomon failed to correct payload (too many errors).")
                    return
                except Exception:
                    st.error("⚠️ Error repairing data with ECC. Too many errors to correct.")
                    return
            else:
                payload = payload_with_ecc

            # if encrypted, decrypt
            if encrypted_flag:
                if not pwd:
                    st.error("This payload is encrypted. Please provide the password used during encoding.")
                    return
                try:
                    payload = self.crypto.decrypt(payload, pwd)
                except Exception:
                    st.error("🔐 Decryption failed. The password is incorrect or the data is corrupted.")
                    return

            # try to interpret as UTF-8 text
            try:
                text = payload.decode("utf-8")
                st.success("Recovered text:")
                st.text_area("Recovered message", text, height=240)
                st.download_button("Download recovered as file", data=payload, file_name=filename)
            except Exception:
                st.info("Recovered binary payload — download below.")
                st.download_button("Download recovered file", data=payload, file_name=filename)


# --- Audio steganography UI (LSB + AES) ---
def audio_stego_section(app):
    st.header("Audio Steganography — LSB + AES")
    st.write("Embed a voice note (record directly or upload) into a WAV carrier file using LSB embedding. Only WAV (PCM 8/16-bit) carrier files are supported.")
    carrier = st.file_uploader(
        "Upload carrier WAV (host file) (PCM WAV, 8 or 16 bit)",
        type=["wav"],
        key="carrier_audio_encode"
    )
    # Persist carrier across reruns
    if carrier:
        # validate uploaded content type if available
        try:
            if getattr(carrier, "type", "").lower() and "wav" not in carrier.type.lower():
                st.error("Only PCM WAV files are supported.")
                return
        except Exception:
            pass
        try:
            st.session_state["audio_carrier"] = carrier.read()
        except Exception:
            st.session_state["audio_carrier"] = None

    # Secret upload (alternative)
    secret_file = st.file_uploader("Or upload secret WAV file to hide (optional)", type=["wav"], key="secret_audio")
    password = st.text_input("Password for AES encryption of secret voice note", type="password", key="audio_pwd")
    parity = st.slider("ECC parity symbols (optional, 0 to disable)", min_value=0, max_value=64, value=0, key="audio_ecc")
    col1, col2 = st.columns(2)
    with col1:
        if st.button("Embed voice into carrier (Encrypt + LSB)", key="embed_audio"):
            if not st.session_state.get("audio_carrier"):
                st.error("Please upload a carrier WAV file.")
                return
            carrier_bytes = st.session_state["audio_carrier"]

            # --- Get secret audio bytes (WebRTC recording > Uploaded WAV) ---
            secret_bytes = None
            filename = "voice.wav"

            if st.session_state.get("webrtc_audio"):
                secret_bytes = st.session_state["webrtc_audio"]
                filename = "recorded.wav"
            elif secret_file:
                try:
                    file_bytes = secret_file.read()
                    if not file_bytes:
                        st.error("Uploaded secret WAV file is empty.")
                        return
                    secret_bytes = file_bytes
                    filename = getattr(secret_file, "name", filename) or filename
                except Exception:
                    st.error("⚠️ Could not read uploaded secret WAV. Please try again.")
                    return
            else:
                st.error("⚠️ Please record audio using the recorder OR upload a WAV file to embed.")
                return

            if secret_bytes:
                try:
                    payload_mgr = PayloadManager()
                    crypto = CryptoManager()
                    if password:
                        secret_enc = crypto.encrypt(secret_bytes, password)
                        encrypted_flag = True
                        payload_data = secret_enc
                    else:
                        encrypted_flag = False
                        payload_data = secret_bytes
                    if parity > 0:
                        payload_data = ECCManager().add_ecc(payload_data, parity)
                    # 1) Pack payload using standard format
                    packed = payload_mgr.pack(filename, payload_data, encrypted_flag, parity)

                    # 2) Validate carrier capacity
                    from steg_utils import estimate_audio_capacity
                    capacity = estimate_audio_capacity(carrier_bytes)["max_payload_bytes"]

                    if len(packed) > capacity:
                        st.error(f"Secret audio too large. Max: {capacity} bytes, Got: {len(packed)} bytes.")
                        return

                    # 3) Embed payload into audio carrier
                    from steg_utils import embed_audio_lsb
                    stego_bytes = embed_audio_lsb(carrier_bytes, packed)

                    st.success("Embedding complete.")
                    # clear saved recording to avoid accidental re-embed
                    st.session_state["webrtc_audio"] = None
                    st.download_button("Download stego WAV", data=stego_bytes, file_name="stego_audio.wav", mime="audio/wav")
                except Exception:
                    st.error("⚠️ Embedding failed. Verify carrier format (PCM WAV) and try a different carrier.")
    
def audio_decode_section(app):
    st.header("Extract audio from stego WAV")

    stego_u = st.file_uploader("Upload stego WAV", type=["wav"], key="audio_decode_upload")
    pwd2 = st.text_input("Password for decryption (leave empty if none)", type="password", key="audio_decode_pwd")

    if st.button("Extract audio", key="do_extract_audio_2"):
        if not stego_u:
            st.warning("📌 Please upload a stego WAV file to extract from.")
            return
        try:
            stego_bytes = stego_u.read()
            from steg_utils import extract_audio_lsb
            raw_bytes = extract_audio_lsb(stego_bytes)  
            try:
                filename, payload, encrypted_flag, ecc_parity = payload_mgr.unpack(raw_bytes)
            except Exception:
                st.error("⚠️ Invalid or corrupted stego audio file. Cannot unpack payload.")
                return
            payload_mgr = PayloadManager()
            # ECC recovery (if used)
            if ecc_parity > 0:
                try:
                    payload = ECCManager().remove_ecc(payload, ecc_parity)
                except:
                    st.error("⚠️ ECC correction failed. Payload damaged.")
                    return

            # Decrypt if needed
            if encrypted_flag:
                if not pwd2:
                    st.error("Password required to decrypt payload.")
                    return
                try:
                    payload = CryptoManager().decrypt(payload, pwd2)
                except:
                    st.error("Incorrect password or corrupted encrypted payload.")
                    return


            st.success(f"Extracted file: {filename}")
            st.audio(payload, format='audio/wav')
            st.download_button("Download extracted voice", data=payload, file_name=filename, mime="audio/wav")
            st.write("")  # prevent Streamlit from rendering None

        except Exception:
            st.error("⚠️ Extraction failed. The file may not contain embedded data or may be corrupted.")
    st.write("")


if __name__ == "__main__":
    app = StegoAppUI()
    app.run()
