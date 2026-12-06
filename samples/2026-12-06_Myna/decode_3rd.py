import gzip
import io
import os
import struct

# 定数定義
C_HEX = "9c772e095a17596603f4fa8847f67e15";
ASSET_N = "isiQpOBfLxJPnCHLM";
ASSET_P1 = "gzwjCxsUlaEMLXOlvf";
ASSET_P2 = "xLJskQCHhRbkLXcreoxM";
ASSET_P3 = "RWJJgCMRQnMCkurVGb";

# AES-GCM 用ライブラリのインポート (cryptography または pycryptodome)
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    def decrypt_aes_gcm(key: bytes, iv: bytes, data: bytes, aad: bytes) -> bytes:
        # data には暗号文 + 16バイトの認証タグ(Tag)が含まれます
        aesgcm = AESGCM(key)
        return aesgcm.decrypt(iv, data, aad)

except ImportError:
    try:
        from Crypto.Cipher import AES

        def decrypt_aes_gcm(key: bytes, iv: bytes, data: bytes, aad: bytes) -> bytes:
            cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
            cipher.update(aad)
            ciphertext = data[:-16]
            tag = data[-16:]
            return cipher.decrypt_and_verify(ciphertext, tag)

    except ImportError:
        raise ImportError(
            "AES-GCM復号のために 'cryptography' または 'pycryptodome' をインストールしてください。\n"
            "例: pip install cryptography"
        )

def recover_key(assets_dir: str, abi: str = None) -> bytes:
    """P1, P2, P3 の asset と ABI から 32バイト (256-bit) の AES 鍵を復元する"""
    p1_path = os.path.join(assets_dir, ASSET_P1)
    p2_path = os.path.join(assets_dir, ASSET_P2)
    p3_path = os.path.join(assets_dir, ASSET_P3)

    with open(p1_path, "rb") as f:
        p1 = f.read(32)
    with open(p2_path, "rb") as f:
        p2 = f.read(32)
    with open(p3_path, "rb") as f:
        p3 = f.read(32)

    if len(p1) < 32 or len(p2) < 32 or len(p3) < 32:
        raise ValueError("Key material files are too short.")

    # 1. 3つのファイルの先頭32バイトをXOR
    base_key = bytearray(32)
    for i in range(32):
        base_key[i] = p1[i] ^ p2[i] ^ p3[i]

    # 検証用チェックサム (C[12] = 0xa2 = 162)
    c_bytes = bytes.fromhex(C_HEX)
    expected_checksum = c_bytes[12]

    # ABI候補 (未指定の場合は一般的な候補を探索してチェックサムが一致するものを自動選択)
    candidate_abis = [abi] if abi else ["arm64-v8a", "armeabi-v7a", "armeabi", "x86_64", "x86"]

    for cand_abi in candidate_abis:
        abi_bytes = cand_abi.encode("utf-8")
        key = bytearray(32)
        for i in range(32):
            key[i] = base_key[i] ^ abi_bytes[i % len(abi_bytes)]

        # チェックサム検証: sum(key[i] * (i + 1)) mod 256
        chk = 0
        for i in range(32):
            chk ^= (key[i] * (i + 1)) & 0xFF

        if chk == expected_checksum:
            print(f"[+] 一致するABIを検出: '{cand_abi}' (Checksum: 0x{chk:02x})")
            return bytes(key)

    raise ValueError("有効なABIが見つかりませんでした (チェックサム不一致)。")


def unpack_payload(assets_dir: str, output_dir: str = "."):
    """Asset N (OhoORlclBPolPWbLfFik) を復号して DEX ファイルを抽出する"""
    os.makedirs(output_dir, exist_ok=True)

    # 1. AES鍵の復元
    key = recover_key(assets_dir)
    print(f"[+] 復号鍵 (256-bit): {key.hex()}")

    # 2. AAD (24バイト) の構築
    # Cの16バイトを先頭に配置、インデックス19を 1 に設定
    aad = bytearray(24)
    aad[0:16] = bytes.fromhex(C_HEX)
    aad[19] = 1
    aad = bytes(aad)

    # 3. ペイロード (N) の読み込み
    payload_path = os.path.join(assets_dir, ASSET_N)
    with open(payload_path, "rb") as f:
        raw_data = f.read()

    stream = io.BytesIO(raw_data)

    # 先頭64バイトをスキップ
    stream.seek(64)

    # DEXファイルの総数を取得 (Big-Endian 4バイト)
    dex_count = struct.unpack(">I", stream.read(4))[0]
    print(f"[*] 含まれるDEXファイル数: {dex_count}")

    for dex_idx in range(dex_count):
        chunk_count = struct.unpack(">I", stream.read(4))[0]
        decrypted_stream = io.BytesIO()

        for chunk_idx in range(chunk_count):
            # 12バイト Nonce (IV)
            iv = stream.read(12)
            # 暗号化チャンク長 (Ciphertext + 16バイト Tag)
            chunk_len = struct.unpack(">I", stream.read(4))[0]
            enc_chunk = stream.read(chunk_len)

            # AES-GCM 復号
            decrypted_chunk = decrypt_aes_gcm(key, iv, enc_chunk, aad)
            decrypted_stream.write(decrypted_chunk)

        # 全チャンクを結合したデータを GZIP 解凍
        decrypted_stream.seek(0)
        with gzip.GzipFile(fileobj=decrypted_stream) as gz:
            dex_data = gz.read()

        out_name = f"classes{dex_idx + 1}.dex"
        out_path = os.path.join(output_dir, out_name)
        with open(out_path, "wb") as out_f:
            out_f.write(dex_data)

        print(f"[+] 抽出完了: {out_path} ({len(dex_data)} bytes)")


if __name__ == "__main__":
    ASSETS_DIR = os.path.join("resources", "assets")
    OUTPUT_DIR = "extracted_dex"
    print(f"[*] 使用するAssetsディレクトリ: {os.path.abspath(ASSETS_DIR)}")
    unpack_payload(ASSETS_DIR, OUTPUT_DIR)
    print(f"[+] 必要に応じてすべてのDEXをZIPにまとめてください")
