"""Streamlit GUI: DNS PCAP forensics + CIA security module."""

from __future__ import annotations

import io
import os
import tempfile

import pandas as pd
import streamlit as st
from PIL import Image

from database import fetch_evidence, init_db, clear_evidence
from dns_analyzer import analyze_pcap, build_risk_chart
from generate_sample_pcap import generate_all
from security_module import (
    HASH_CRITERIA,
    InvalidToken,
    analyze_text_security,
    build_avalanche_figure,
    build_performance_figure,
    bytes_to_image,
    ciphertext_preview_image,
    decrypt_bytes,
    decrypt_text,
    demonstrate_hash_criteria,
    encrypt_bytes,
    encrypt_text,
    generate_fernet_key,
    generate_rsa_keypair,
    make_demo_image,
    measure_text_performance,
    sign_text,
    verify_signature,
)

st.set_page_config(page_title="DNS Threat Detection & Security Lab", layout="wide")
init_db()

if "fernet_key" not in st.session_state:
    st.session_state.fernet_key = generate_fernet_key()
if "rsa" not in st.session_state:
    st.session_state.rsa = generate_rsa_keypair()
if "last_token" not in st.session_state:
    st.session_state.last_token = ""
if "last_signature" not in st.session_state:
    st.session_state.last_signature = b""
if "last_signed_text" not in st.session_state:
    st.session_state.last_signed_text = ""


def _evidence_frame() -> pd.DataFrame:
    rows = fetch_evidence()
    if not rows:
        return pd.DataFrame(
            columns=[
                "id",
                "timestamp",
                "source_ip",
                "domain",
                "score",
                "risk_level",
                "explanation",
                "pcap_hash",
            ]
        )
    return pd.DataFrame(rows)


st.title("Lightweight Explainable DNS Threat Detection and PCAP Forensics")
st.caption(
    "Solo evaluation lab: Scapy PCAP analysis → SQLite evidence → Streamlit GUI, "
    "plus a CIA security module (Fernet, SHA-256, RSA)."
)

tab_dns, tab_sec, tab_about = st.tabs(
    ["DNS Forensics", "Security Module", "About / Mapping"]
)

with tab_dns:
    st.subheader("PCAP analysis (Scapy) and SQLite forensics")
    col_a, col_b, col_c = st.columns(3)
    with col_a:
        if st.button("Generate sample PCAPs", width="stretch"):
            try:
                normal, suspicious = generate_all()
                st.success(f"Wrote `{os.path.basename(normal)}` and `{os.path.basename(suspicious)}`.")
            except Exception as exc:
                st.error(f"PCAP generation failed: {exc}")
    with col_b:
        run_normal = st.button("Analyze sample_normal.pcap", width="stretch")
    with col_c:
        run_susp = st.button("Analyze sample_suspicious.pcap", width="stretch")

    uploaded = st.file_uploader("Upload a PCAP", type=["pcap", "pcapng", "cap"])
    run_upload = st.button("Analyze uploaded PCAP")
    
    # --- CLEAR DATABASE BUTTON ---
    if st.button("🗑️ Clear Database Evidence"):
        clear_evidence()
        st.success("Database cleared successfully! You can now run a fresh analysis.")
        st.rerun()
    # -----------------------------

    target_path = None
    if run_normal:
        target_path = os.path.join(os.path.dirname(__file__), "sample_normal.pcap")
    elif run_susp:
        target_path = os.path.join(os.path.dirname(__file__), "sample_suspicious.pcap")
    elif run_upload:
        if uploaded is None:
            st.warning("Choose a PCAP file first.")
        else:
            tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".pcap")
            tmp.write(uploaded.getbuffer())
            tmp.close()
            target_path = tmp.name

    if target_path:
        if not os.path.isfile(target_path):
            st.error(f"File not found: {target_path}. Generate sample PCAPs first.")
        else:
            with st.spinner("Parsing packets and scoring DNS queries..."):
                try:
                    result = analyze_pcap(target_path, store=True)
                    st.session_state["last_analysis"] = result
                    st.success(
                        f"Analyzed {result['efficiency']['packets_analyzed']} packets "
                        f"({result['efficiency']['dns_queries']} DNS queries). "
                        f"SHA-256: `{result['pcap_hash'][:32]}...`"
                    )
                except Exception as exc:
                    st.error(f"Analyzer failed: {exc}")

    last = st.session_state.get("last_analysis")
    if last:
        eff = last["efficiency"]
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Processing time (s)", eff["processing_time_s"])
        m2.metric("Packets / second", eff["packets_per_second"])
        m3.metric("Packets analyzed", eff["packets_analyzed"])
        m4.metric("RSS memory (MB)", eff["rss_mb"])
        st.caption(f"Memory delta during analysis: {eff['memory_delta_mb']} MB")

        if last["records"]:
            top = max(last["records"], key=lambda r: r["score"])
            st.info(f"Highest-risk explanation: {top['explanation']}")
        st.pyplot(last["figure"], width="stretch")

    st.markdown("#### SQLite evidence (`forensics.db`)")
    frame = _evidence_frame()
    if frame.empty:
        st.info("Evidence table is empty. Generate and analyze a PCAP to populate it.")
    else:
        st.dataframe(frame, width="stretch", hide_index=True)
        csv_bytes = frame.to_csv(index=False).encode("utf-8")
        st.download_button(
            "Download evidence CSV",
            data=csv_bytes,
            file_name="dns_evidence.csv",
            mime="text/csv",
        )
        if last and last.get("figure") is None:
            st.pyplot(build_risk_chart(last["records"]), width="stretch")

with tab_sec:
    st.subheader("Two-device CIA lab: Alice and Bob")
    st.write(
        "Alice (device A) and Bob (device B) share one Fernet key for confidentiality. "
        "SHA-256 provides integrity checks. RSA-PSS signatures provide authentication."
    )
    
    # --- EDITABLE FERNET KEY ---
    edited_key = st.text_input(
        "Shared Fernet Key (Edit this to test failure)", 
        value=st.session_state.fernet_key.decode("ascii")
    )
    # ---------------------------

    st.markdown("### 1. Text confidentiality (Fernet)")
    plaintext = st.text_area(
        "Plaintext",
        value="Meet at 09:00. DNS lab confirmation from Alice to Bob.",
        height=80,
    )
    c1, c2 = st.columns(2)
    with c1:
        if st.button("Encrypt text (Alice → Bob)"):
            try:
                enc = encrypt_text(plaintext, st.session_state.fernet_key)
                st.session_state.last_token = enc["ciphertext_b64"]
                st.session_state.last_enc = enc
                st.success("Encrypted with the shared Fernet key.")
            except Exception as exc:
                st.error(f"Encrypt failed: {exc}")
    with c2:
        if st.button("Decrypt text (Bob)"):
            token = st.session_state.get("last_token", "")
            if not token:
                st.warning("Encrypt something first.")
            else:
                try:
                    # Uses the potentially edited key
                    recovered = decrypt_text(token, edited_key.encode("ascii"))
                    st.session_state.last_plain = recovered
                    st.success("Decryption verified.")
                except InvalidToken:
                    st.error("Invalid token or wrong key.")
                except Exception as exc:
                    st.error(f"Decrypt failed: {exc}")

    enc = st.session_state.get("last_enc")
    if enc:
        st.markdown("**Plaintext**")
        st.write(enc["plaintext"])
        st.markdown("**Ciphertext (hex)**")
        st.code(enc["ciphertext_hex"], language="text")
        st.markdown("**Ciphertext (Fernet token / Base64)**")
        st.code(enc["ciphertext_b64"], language="text")
    if "last_plain" in st.session_state:
        st.markdown("**Decrypted plaintext**")
        st.write(st.session_state.last_plain)

    if plaintext.strip():
        metrics = analyze_text_security(plaintext)
        st.markdown("#### Text security metrics (confusion / diffusion / avalanche)")
        k1, k2, k3, k4 = st.columns(4)
        k1.metric("Confusion entropy", f"{metrics['confusion_entropy']} / 8.0")
        k2.metric("Diffusion index", f"{metrics['diffusion_index']}%")
        k3.metric("Avalanche (bits)", f"{metrics['avalanche_bit_pct']}%")
        k4.metric("Avalanche (bytes)", f"{metrics['avalanche_char_pct']}%")
        st.caption(metrics["notes"])
        st.pyplot(build_avalanche_figure(metrics), width="stretch")

        perf = measure_text_performance(plaintext, st.session_state.fernet_key)
        st.markdown("#### Text performance")
        p1, p2, p3, p4 = st.columns(4)
        p1.metric("Encrypt time (ms)", perf["encrypt_time_ms"])
        p2.metric("Decrypt time (ms)", perf["decrypt_time_ms"])
        p3.metric("Encrypt MB/s", perf["encrypt_speed_mb_s"])
        p4.metric("Decrypt MB/s", perf["decrypt_speed_mb_s"])
        st.pyplot(build_performance_figure(perf), width="stretch")

    st.markdown("### 2. Image confidentiality")
    img_file = st.file_uploader("Upload an image (optional)", type=["png", "jpg", "jpeg", "bmp"])
    src_image: Image.Image
    raw_bytes: bytes
    if img_file is not None:
        raw_bytes = bytes(img_file.getbuffer())
        try:
            src_image = bytes_to_image(raw_bytes)
        except Exception as exc:
            st.error(f"Could not read image: {exc}")
            src_image = make_demo_image()
            buf = io.BytesIO()
            src_image.save(buf, format="PNG")
            raw_bytes = buf.getvalue()
    else:
        src_image = make_demo_image()
        buf = io.BytesIO()
        src_image.save(buf, format="PNG")
        raw_bytes = buf.getvalue()
        st.caption("No upload yet — using a generated demo image.")

    ic1, ic2, ic3 = st.columns(3)
    with ic1:
        st.image(src_image, caption="Original (Alice)", width="stretch")
    cipher_img = None
    recovered_img = None
    if st.button("Encrypt / decrypt image"):
        try:
            token = encrypt_bytes(raw_bytes, st.session_state.fernet_key)
            recovered = decrypt_bytes(token, st.session_state.fernet_key)
            cipher_img = ciphertext_preview_image(token)
            recovered_img = bytes_to_image(recovered)
            st.session_state["img_cipher_preview"] = cipher_img
            st.session_state["img_recovered"] = recovered_img
            st.success(f"Image token size: {len(token)} bytes.")
        except Exception as exc:
            st.error(f"Image crypto failed: {exc}")
    with ic2:
        preview = st.session_state.get("img_cipher_preview")
        if preview is not None:
            st.image(preview, caption="Ciphertext byte map (not a real photo)", width="stretch")
        else:
            st.write("Cipher preview appears after encryption.")
    with ic3:
        rec = st.session_state.get("img_recovered")
        if rec is not None:
            st.image(rec, caption="Decrypted (Bob)", width="stretch")
        else:
            st.write("Decrypted image appears after encryption.")

    st.markdown("### 3. SHA-256 integrity (three criteria)")
    hash_input = st.text_input("Message to hash", value="integrity-check-alice-bob")
    demo = demonstrate_hash_criteria(hash_input)
    st.write(f"Digest generation time: **{demo['generation_time_ms']} ms**")
    st.code(demo["original_digest"], language="text")
    st.write(
        f"One-character tweak `{demo['tweaked_text']}` → digest differs: "
        f"**{demo['digests_differ']}**"
    )
    st.code(demo["tweaked_digest"], language="text")
    st.markdown(
        f"- **Pre-image resistance:** {HASH_CRITERIA['pre_image_resistance']}\n"
        f"- **Second pre-image resistance:** {HASH_CRITERIA['second_pre_image_resistance']}\n"
        f"- **Collision resistance:** {HASH_CRITERIA['collision_resistance']}"
    )

    st.markdown("### 4. RSA authentication (sign / verify)")
    rsa_bundle = st.session_state.rsa
    st.caption(
        f"RSA-{rsa_bundle['key_size']} keypair generated in {rsa_bundle['generation_time_ms']} ms "
        "(Alice's private key signs; Bob verifies with the public key)."
    )
    sign_msg = st.text_input("Message to sign", value="PCAP evidence sealed by Alice")
    s1, s2 = st.columns(2)
    with s1:
        if st.button("Sign message"):
            try:
                signed = sign_text(rsa_bundle["private_key"], sign_msg)
                st.session_state.last_signature = signed["signature_bytes"]
                st.session_state.last_signed_text = sign_msg
                st.session_state.last_sign_meta = signed
                st.success("Signature created.")
            except Exception as exc:
                st.error(f"Sign failed: {exc}")
    with s2:
        if st.button("Verify signature"):
            sig = st.session_state.get("last_signature", b"")
            msg = sign_msg 
            if not sig:
                st.warning("Sign a message first.")
            else:
                checked = verify_signature(rsa_bundle["public_key"], msg, sig)
                st.session_state.last_verify = checked
                if checked["valid"]:
                    st.success("Signature valid — authentication holds.")
                else:
                    st.error("Signature invalid.")
    meta = st.session_state.get("last_sign_meta")
    if meta:
        st.write(f"Sign time: **{meta['sign_time_ms']} ms**")
        st.code(meta["signature_truncated"], language="text")
    ver = st.session_state.get("last_verify")
    if ver:
        st.write(f"Verify time: **{ver['verify_time_ms']} ms** — valid={ver['valid']}")

    with st.expander("Alice's RSA public key (PEM)"):
        st.code(rsa_bundle["public_pem"], language="text")

with tab_about:
    st.subheader("How this solo project maps to the evaluation brief")
    
    st.markdown("**Shared-list modules implemented**")
    st.markdown("1. **PCAP Analysis (PCAP to SQLite)** — `dns_analyzer.py` parses packets with Scapy `rdpcap`, scores each DNS query, and writes rows into `forensics.db` via `database.py`.")
    st.markdown("2. **Traffic Analysis (programmatic packet analysis)** — query name, length, Shannon entropy, frequency, unique-subdomain ratio, source IP, and timestamp are extracted in Python (Scapy only; no PyShark/tshark).")
    
    st.markdown("**Two-device simulation**")
    st.markdown(
        """
| Role | Address / identity | Traffic |
| --- | --- | --- |
| Device 1 | `192.168.1.10` | `sample_normal.pcap` — ordinary names (`google.com`, `example.com`) |
| Device 2 | `192.168.1.20` | `sample_suspicious.pcap` — long high-entropy labels (tunnel/exfil pattern) |
| Alice / Bob | shared Fernet key + RSA keypair | confidentiality, integrity, authentication lab |
"""
    )
    
    st.markdown("**CIA coverage**")
    st.markdown("- Confidentiality: Fernet encrypt/decrypt for text and images.")
    st.markdown("- Integrity: SHA-256 with pre-image, second pre-image, and collision-resistance notes.")
    st.markdown("- Authentication: RSA-PSS sign and verify with timing.")
    
    st.markdown("**Efficiency**")
    st.markdown("The DNS tab reports wall-clock seconds, packets/second throughput, and `psutil` RSS memory. The security tab reports encrypt/decrypt milliseconds and MB/s plus avalanche graphics.")
    
    st.markdown("**Run**")
    st.code("pip install -r requirements.txt\npython generate_sample_pcap.py\nstreamlit run main_dashboard.py", language="bash")