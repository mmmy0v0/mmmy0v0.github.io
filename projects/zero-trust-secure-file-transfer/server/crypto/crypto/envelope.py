# -*- coding: utf-8 -*-
"""
数字信封模块
------------
本模块实现"数字信封"（Digital Envelope）机制：
    1. 使用随机生成的 AES-256 密钥对文件内容进行对称加密（效率高，适合大文件）；
    2. 使用接收方的 RSA 公钥对该 AES 密钥进行非对称加密（安全分发密钥）；
    3. 将“RSA 加密后的 AES 密钥”与“AES 加密后的文件数据”打包在一起，
       构成完整的数字信封，只有持有对应 RSA 私钥的接收方才能打开信封、
       还原出 AES 密钥进而解密出原始文件内容。

本模块复用了已实现的 aes_utils.py（AES-256-GCM 文件加解密）
和 rsa_utils.py（RSA 密钥管理）模块。

注意事项：
1. 本模块不使用 pickle 模块，避免反序列化带来的安全风险。
2. 密钥不硬编码，AES 密钥由程序随机生成，RSA 密钥由调用方通过参数传入。
3. 使用临时文件在内存与 aes_utils 提供的“基于文件路径”的加解密接口之间
   进行数据搬运，临时文件在使用完毕后会被立即删除。
"""

import os
import tempfile

from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA

try:
    from . import aes_utils
    from . import rsa_utils
except ImportError:
    import aes_utils
    import rsa_utils


def _normalize_rsa_key(key):
    """
    将传入的 RSA 密钥统一转换为 pycryptodome 的 RSA.RsaKey 对象。

    功能说明：
        rsa_utils 中的公钥/私钥既可能是 RSA.RsaKey 对象，
        也可能是 PEM 格式的字节串或字符串，本函数统一将其
        转换为 RSA.RsaKey 对象，便于后续使用 PKCS1_OAEP 加解密。

    参数：
        key (RSA.RsaKey、bytes 或 str): 待规范化的 RSA 密钥。

    返回值：
        RSA.RsaKey: 规范化后的 RSA 密钥对象。
    """
    # 若已经是 RSA 密钥对象，直接返回
    if isinstance(key, RSA.RsaKey):
        return key

    # 若是字符串，先编码为字节串
    if isinstance(key, str):
        key = key.encode("utf-8")

    # 若是 PEM 格式字节串，导入为 RSA 密钥对象
    return RSA.import_key(key)


def create_envelope(file_path, recipient_public_key):
    """
    创建数字信封：使用随机 AES-256 密钥加密文件，再用接收方 RSA 公钥加密该 AES 密钥。

    功能说明：
        1. 随机生成一个 AES-256 密钥；
        2. 调用 aes_utils.encrypt_file 使用该密钥以 AES-256-GCM 模式加密指定文件
           （加密结果内部格式为 nonce + tag + 密文）；
        3. 使用接收方的 RSA 公钥（通过 PKCS1_OAEP 方案）加密上述 AES 密钥；
        4. 将“RSA 加密后的 AES 密钥”“nonce”“tag”“AES 加密后的文件密文”
           打包为一个字典结构（数字信封），返回给调用方。

    参数：
        file_path (str): 待加密的原始文件路径。
        recipient_public_key (RSA.RsaKey、bytes 或 str): 接收方的 RSA 公钥，
            可以是 rsa_utils.load_public_key 返回的密钥对象，
            也可以是 PEM 格式的字节串/字符串。

    返回值：
        dict: 数字信封，包含以下字段：
            "encrypted_key" (bytes): 使用接收方 RSA 公钥加密后的 AES 密钥密文。
            "nonce" (bytes): AES-GCM 加密使用的随机数（16 字节）。
            "tag" (bytes): AES-GCM 加密产生的认证标签（16 字节）。
            "ciphertext" (bytes): 使用 AES 密钥加密后的文件数据密文。
    """
    # 规范化接收方公钥为 RSA 密钥对象
    public_key = _normalize_rsa_key(recipient_public_key)

    # 1. 随机生成一个 AES-256 密钥（复用 aes_utils 中的密钥生成函数）
    aes_key = aes_utils.generate_aes_key()

    # 2. 使用临时文件作为 aes_utils.encrypt_file 的输出目标，
    #    加密完成后再从临时文件中读出 nonce、tag、密文数据
    temp_fd, temp_encrypted_path = tempfile.mkstemp(suffix=".enc")
    os.close(temp_fd)  # 立即关闭系统级文件描述符，后续通过路径读写文件

    try:
        # 复用 aes_utils 中的文件加密函数，加密结果写入临时文件
        # 输出格式为：nonce(16字节) + tag(16字节) + 密文
        aes_utils.encrypt_file(file_path, temp_encrypted_path, aes_key)

        # 读取临时文件内容，并拆分出 nonce、tag、密文三部分
        with open(temp_encrypted_path, "rb") as f:
            encrypted_data = f.read()

        nonce = encrypted_data[:16]
        tag = encrypted_data[16:32]
        ciphertext = encrypted_data[32:]
    finally:
        # 无论加密是否成功，都清理临时文件，避免明文/密钥相关中间数据残留磁盘
        if os.path.exists(temp_encrypted_path):
            os.remove(temp_encrypted_path)

    # 3. 使用接收方的 RSA 公钥，通过 PKCS1_OAEP 方案加密 AES 密钥
    rsa_cipher = PKCS1_OAEP.new(public_key)
    encrypted_key = rsa_cipher.encrypt(aes_key)

    # 4. 组装并返回数字信封结构
    envelope_data = {
        "encrypted_key": encrypted_key,
        "nonce": nonce,
        "tag": tag,
        "ciphertext": ciphertext,
    }

    return envelope_data


def open_envelope(envelope_data, recipient_private_key):
    """
    打开数字信封：使用接收方 RSA 私钥解密出 AES 密钥，再用 AES 密钥解密出原始文件数据。

    功能说明：
        1. 使用接收方的 RSA 私钥（通过 PKCS1_OAEP 方案）解密信封中的
           “加密后的 AES 密钥”，还原出真实的 AES-256 密钥；
        2. 将信封中的 nonce、tag、密文重新拼装为 aes_utils 加密输出的格式
           （nonce + tag + 密文），写入临时文件；
        3. 调用 aes_utils.decrypt_file 使用还原出的 AES 密钥解密该临时文件
           （解密过程中会自动校验认证标签 tag，确保数据未被篡改）；
        4. 读取解密后的临时文件内容，即为原始文件数据，返回给调用方。

    参数：
        envelope_data (dict): 由 create_envelope 生成的数字信封，
            须包含 "encrypted_key"、"nonce"、"tag"、"ciphertext" 四个字段。
        recipient_private_key (RSA.RsaKey、bytes 或 str): 接收方的 RSA 私钥，
            可以是 rsa_utils.load_private_key 返回的密钥对象，
            也可以是 PEM 格式的字节串/字符串（未加密的私钥）。

    返回值：
        bytes: 解密还原后的原始文件数据。

    异常：
        ValueError: 当 RSA 解密失败（私钥不匹配）或 AES-GCM 认证标签校验
            失败（数据被篡改或密钥错误）时抛出。
        KeyError: 当 envelope_data 缺少必要字段时抛出。
    """
    # 规范化接收方私钥为 RSA 密钥对象
    private_key = _normalize_rsa_key(recipient_private_key)

    # 1. 使用 RSA 私钥解密出 AES 密钥
    rsa_cipher = PKCS1_OAEP.new(private_key)
    aes_key = rsa_cipher.decrypt(envelope_data["encrypted_key"])

    # 2. 将 nonce、tag、密文按照 aes_utils 约定的格式重新拼装，
    #    写入临时文件，以便复用 aes_utils.decrypt_file 进行解密
    reconstructed_data = (
        envelope_data["nonce"] + envelope_data["tag"] + envelope_data["ciphertext"]
    )

    in_fd, temp_encrypted_path = tempfile.mkstemp(suffix=".enc")
    os.close(in_fd)
    out_fd, temp_decrypted_path = tempfile.mkstemp(suffix=".dec")
    os.close(out_fd)

    try:
        with open(temp_encrypted_path, "wb") as f:
            f.write(reconstructed_data)

        # 3. 复用 aes_utils 中的文件解密函数还原原始文件内容
        #    该函数内部会自动校验认证标签 tag，若数据被篡改会抛出异常
        aes_utils.decrypt_file(temp_encrypted_path, temp_decrypted_path, aes_key)

        # 4. 读取解密后的原始文件数据
        with open(temp_decrypted_path, "rb") as f:
            original_data = f.read()
    finally:
        # 清理临时文件，避免明文/密钥相关中间数据残留磁盘
        if os.path.exists(temp_encrypted_path):
            os.remove(temp_encrypted_path)
        if os.path.exists(temp_decrypted_path):
            os.remove(temp_decrypted_path)

    return original_data


if __name__ == "__main__":
    # 简单的命令行使用示例：
    #   创建信封: python envelope.py create <原始文件> <接收方公钥文件> <信封输出目录>
    #   打开信封: python envelope.py open <信封目录> <接收方私钥文件> <私钥密码> <解密输出文件>
    import sys

    if len(sys.argv) < 2:
        print("用法:")
        print("  创建信封: python envelope.py create <原始文件> <接收方公钥文件> <信封输出目录>")
        print("  打开信封: python envelope.py open <信封目录> <接收方私钥文件> <私钥密码> <解密输出文件>")
        sys.exit(1)

    action = sys.argv[1]

    if action == "create":
        src_file, pub_key_path, out_dir = sys.argv[2], sys.argv[3], sys.argv[4]

        # 加载接收方公钥
        recipient_pub = rsa_utils.load_public_key(pub_key_path)

        # 创建数字信封
        envelope = create_envelope(src_file, recipient_pub)

        # 将信封各字段分别写入文件，便于持久化保存与传输
        os.makedirs(out_dir, exist_ok=True)
        with open(os.path.join(out_dir, "encrypted_key.bin"), "wb") as f:
            f.write(envelope["encrypted_key"])
        with open(os.path.join(out_dir, "nonce.bin"), "wb") as f:
            f.write(envelope["nonce"])
        with open(os.path.join(out_dir, "tag.bin"), "wb") as f:
            f.write(envelope["tag"])
        with open(os.path.join(out_dir, "ciphertext.bin"), "wb") as f:
            f.write(envelope["ciphertext"])

        print("数字信封已创建，保存至目录: {}".format(out_dir))

    elif action == "open":
        env_dir, priv_key_path, priv_pwd, out_file = (
            sys.argv[2],
            sys.argv[3],
            sys.argv[4],
            sys.argv[5],
        )

        # 加载接收方私钥（使用密码解密）
        recipient_priv = rsa_utils.load_private_key(priv_key_path, priv_pwd)

        # 从目录中读取信封各字段，重新组装为字典
        with open(os.path.join(env_dir, "encrypted_key.bin"), "rb") as f:
            enc_key = f.read()
        with open(os.path.join(env_dir, "nonce.bin"), "rb") as f:
            nonce_data = f.read()
        with open(os.path.join(env_dir, "tag.bin"), "rb") as f:
            tag_data = f.read()
        with open(os.path.join(env_dir, "ciphertext.bin"), "rb") as f:
            cipher_data = f.read()

        envelope = {
            "encrypted_key": enc_key,
            "nonce": nonce_data,
            "tag": tag_data,
            "ciphertext": cipher_data,
        }

        # 打开信封，还原原始文件数据
        plain_data = open_envelope(envelope, recipient_priv)

        with open(out_file, "wb") as f:
            f.write(plain_data)

        print("数字信封已打开，原始文件已还原至: {}".format(out_file))

    else:
        print("未知操作: {}".format(action))
        sys.exit(1)

