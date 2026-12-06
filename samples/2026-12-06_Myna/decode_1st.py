import gzip
import io
import os
import struct

n = [253, 12, 40]
enc_dex="okjszfUBUs"
enc_assets="NjKBMhfmPbK"

def decrypt_bytes(raw_data: bytes) -> bytes:
    """ヘッダーをスキップし、バイト単位の復号を行ってGZIP解凍したデータを返す"""
    stream = io.BytesIO(raw_data)

    # 1. 先頭24バイトをスキップ
    stream.seek(24)

    # 2. サイズ(int: 4バイト Big-Endian)を取得
    size = struct.unpack(">I", stream.read(4))[0]

    # 3. 指定サイズ分読み込み、バイト変換
    encrypted_payload = stream.read(size)
    decrypted_buf = bytearray(size)
    for idx, b in enumerate(encrypted_payload):
        # Java: (byte) (((b ^ 48) - 173) ^ 167)
        decrypted_buf[idx] = (((b ^ n[0]) - n[1]) ^ n[2]) & 0xFF

    # 4. GZIP解凍
    with gzip.GzipFile(fileobj=io.BytesIO(decrypted_buf)) as gz:
        return gz.read()


def decrypt_dex_asset(asset_path: str, output_path: str):
    """attachBaseContext で読み込まれる DEX ファイル (xhztcsxret) の復号"""
    with open(asset_path, "rb") as f:
        data = f.read()

    dex_data = decrypt_bytes(data)
    with open(output_path, "wb") as f:
        f.write(dex_data)
    print(f"[+] DEX抽出完了: {output_path} ({len(dex_data)} bytes)")


def unpack_archive_asset(asset_path: str, output_dir: str):
    """motyiuqw で展開されるアーカイブファイル (NoRNnOegeZt) の復号とファイル抽出"""
    with open(asset_path, "rb") as f:
        data = f.read()

    decompressed_data = decrypt_bytes(data)
    stream = io.BytesIO(decompressed_data)

    # 格納されているファイル総数
    file_count = struct.unpack(">I", stream.read(4))[0]
    print(f"[*] アーカイブ内ファイル数: {file_count}")

    for _ in range(file_count):
        # ファイル名
        name_len = struct.unpack(">I", stream.read(4))[0]
        file_name = stream.read(name_len).decode("utf-8")

        # ファイルサイズとデータ
        file_size = struct.unpack(">I", stream.read(4))[0]
        file_content = stream.read(file_size)

        out_file_path = os.path.join(output_dir, file_name)
        os.makedirs(os.path.dirname(out_file_path), exist_ok=True)

        with open(out_file_path, "wb") as out_f:
            out_f.write(file_content)

        print(f"  -> 抽出: {file_name} ({file_size} bytes)")


if __name__ == "__main__":
    # assets フォルダ内のファイルパスに合わせて調整してください
    # 1. xhztcsxret (DEXファイル) の復号
    decrypt_dex_asset(enc_dex, "unpacked_payload.dex")

    # 2. NoRNnOegeZt (assets_i 配下に展開されるファイル群) の復号
    unpack_archive_asset(enc_assets, "extracted_assets_i")
    pass