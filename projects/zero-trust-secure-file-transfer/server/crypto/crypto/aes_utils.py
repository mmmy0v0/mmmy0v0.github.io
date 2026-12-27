# -*- coding: utf-8 -*-
"""
AES 加密工具模块
----------------
本模块基于 pycryptodome 库实现 AES-256-GCM 模式的文件加密与解密功能。

文件加密输出格式（写入到输出文件中的字节顺序）：
    nonce(16字节) + tag(16字节) + 密文(变长)

注意事项：
1. 本模块不使用 pickle 模块，避免反序列化带来的安全风险。
2. 密钥不得硬编码，所有密钥均通过函数参数传入，由调用方负责生成、保管和分发。
"""

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import HMAC, SHA256

# AES-256 密钥长度（字节），256 位 = 32 字节
_AES_256_KEY_LENGTH = 32

# GCM 模式下 nonce（随机数）的推荐长度（字节）
_GCM_NONCE_LENGTH = 16

# GCM 模式下认证标签（tag）的长度（字节）
_GCM_TAG_LENGTH = 16

# 文件读写时的分块大小（字节），用于分块处理大文件
_CHUNK_SIZE = 65536  # 64KB

# PBKDF2 密钥派生函数的迭代次数，不少于 100000 次
_PBKDF2_ITERATIONS = 200000

# PBKDF2 使用的哈希算法输出长度（SHA-256 输出 32 字节）
_PBKDF2_HASH_LEN = 32

# 随机盐值的长度（字节），至少 16 字节
_SALT_LENGTH = 16


def generate_aes_key():
    """
    生成一个 256 位（32 字节）的随机 AES 密钥。

    功能说明：
        使用 pycryptodome 提供的密码学安全随机数生成器生成密钥，
        适用于 AES-256 加密算法。

    参数：
        无。

    返回值：
        bytes: 长度为 32 字节（256 位）的随机密钥。
    """
    # 使用密码学安全的随机数生成器生成 32 字节（256 位）密钥
    return get_random_bytes(_AES_256_KEY_LENGTH)


def generate_salt(length=_SALT_LENGTH):
    """
    生成用于 PBKDF2 密钥派生的随机盐值。

    功能说明：
        使用 pycryptodome 提供的密码学安全随机数生成器生成指定长度的盐值。
        盐值是 PBKDF2 算法中不可或缺的参数，用于防止彩虹表攻击，
        确保相同密码在不同盐值下派生出不同的密钥。

    参数：
        length (int): 盐值的长度（字节），默认值为 _SALT_LENGTH（16 字节），
                      建议至少使用 16 字节的盐值以保证安全性。

    返回值：
        bytes: 长度为 length 字节的随机盐值。
    """
    # 使用密码学安全的随机数生成器生成指定长度的盐值
    return get_random_bytes(length)


def derive_key_from_password(password, salt, dklen=_AES_256_KEY_LENGTH):
    """
    使用 PBKDF2-HMAC-SHA256 算法从用户密码派生加密密钥。

    功能说明：
        调用 pycryptodome 库提供的 PBKDF2 实现，结合指定的盐值和密码，
        使用 HMAC-SHA256 作为底层伪随机函数进行多次迭代运算，
        最终派生出指定长度的加密密钥。迭代次数为 200000 次，
        可有效抵抗暴力破解攻击。

    参数：
        password (str): 用户输入的密码，将使用 UTF-8 编码转换为字节。
        salt (bytes): 盐值，通常由 generate_salt() 函数生成，
                      长度至少 16 字节，每次密钥派生应使用不同的盐值。
        dklen (int): 期望派生的密钥长度（字节），默认值为 32 字节，
                     适用于 AES-256 加密算法。

    返回值：
        bytes: 长度为 dklen 字节的派生密钥，可直接用于 AES 等对称加密算法。

    异常：
        TypeError: 当 password 参数不是字符串类型时抛出。
        ValueError: 当 salt 长度过短或 dklen 非正数时抛出。
    """
    # 校验 password 参数类型，确保为字符串
    if not isinstance(password, str):
        raise TypeError("password 参数必须是字符串类型，当前类型为 {}".format(type(password).__name__))

    # 校验盐值长度，至少 16 字节
    if len(salt) < _SALT_LENGTH:
        raise ValueError("盐值长度至少为 {} 字节，当前长度为 {} 字节".format(_SALT_LENGTH, len(salt)))

    # 校验派生密钥长度必须为正数
    if dklen <= 0:
        raise ValueError("派生密钥长度 dklen 必须为正数，当前值为 {}".format(dklen))

    # 将密码字符串使用 UTF-8 编码转换为字节序列
    password_bytes = password.encode("utf-8")

    # 调用 pycryptodome 的 PBKDF2 函数进行密钥派生
    # prf: 使用 HMAC-SHA256 作为伪随机函数（PBKDF2 算法标准要求）
    # count: 迭代次数 200000 次，增加攻击者的暴力破解成本
    key = PBKDF2(
        password=password_bytes,
        salt=salt,
        dkLen=dklen,
        count=_PBKDF2_ITERATIONS,
        prf=lambda p, s: HMAC.new(p, s, SHA256).digest(),
    )

    return key


def encrypt_file(input_path, output_path, key):
    """
    使用 AES-256-GCM 模式加密文件。

    功能说明：
        读取 input_path 指定的原始文件内容，使用传入的 key 和随机生成的
        nonce 通过 AES-256-GCM 模式进行加密，并将加密结果按照
        “nonce + tag + 密文” 的格式写入 output_path 指定的输出文件。
        GCM 模式在提供机密性的同时还能提供完整性和真实性校验（认证标签 tag）。

    参数：
        input_path (str): 待加密的原始文件路径。
        output_path (str): 加密结果的输出文件路径。
        key (bytes): AES 密钥，长度必须为 32 字节（256 位）。

    返回值：
        无。加密结果直接写入 output_path 指定的文件。

    异常：
        ValueError: 当密钥长度不是 32 字节时抛出。
        FileNotFoundError: 当 input_path 指定的文件不存在时抛出。
    """
    # 校验密钥长度是否符合 AES-256 要求
    if len(key) != _AES_256_KEY_LENGTH:
        raise ValueError("AES-256 密钥长度必须为 32 字节，当前长度为 {} 字节".format(len(key)))

    # 随机生成 nonce（每次加密都应使用不同的 nonce，避免安全性被破坏）
    nonce = get_random_bytes(_GCM_NONCE_LENGTH)

    # 创建 AES-GCM 模式的加密器
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

    # 以二进制方式读取原始文件的全部内容并分块进行加密
    ciphertext_chunks = []
    with open(input_path, "rb") as f_in:
        while True:
            chunk = f_in.read(_CHUNK_SIZE)
            if not chunk:
                break
            # 分块加密并累积密文，最终的认证标签需在全部数据处理完后统一生成
            ciphertext_chunks.append(cipher.encrypt(chunk))

    # 完成加密后生成认证标签（tag），用于后续解密时校验数据完整性与真实性
    tag = cipher.digest()

    # 按照 “nonce + tag + 密文” 的格式写入输出文件
    with open(output_path, "wb") as f_out:
        f_out.write(nonce)
        f_out.write(tag)
        for chunk in ciphertext_chunks:
            f_out.write(chunk)


def decrypt_file(input_path, output_path, key):
    """
    解密由 encrypt_file 函数加密的文件，还原出原始文件内容。

    功能说明：
        读取 input_path 指定的加密文件，按照 “nonce + tag + 密文” 的格式
        依次解析出 nonce、tag 和密文数据，使用传入的 key 通过 AES-256-GCM
        模式进行解密，并校验认证标签以确保数据未被篡改，最终将解密结果
        写入 output_path 指定的文件。

    参数：
        input_path (str): 待解密的加密文件路径（由 encrypt_file 生成）。
        output_path (str): 解密结果（原始文件）的输出路径。
        key (bytes): AES 密钥，长度必须为 32 字节（256 位），须与加密时使用的密钥一致。

    返回值：
        无。解密结果直接写入 output_path 指定的文件。

    异常：
        ValueError: 当密钥长度不是 32 字节，或加密文件格式不正确时抛出。
        FileNotFoundError: 当 input_path 指定的文件不存在时抛出。
        ValueError (来自 pycryptodome): 当认证标签校验失败（数据被篡改或密钥错误）时抛出。
    """
    # 校验密钥长度是否符合 AES-256 要求
    if len(key) != _AES_256_KEY_LENGTH:
        raise ValueError("AES-256 密钥长度必须为 32 字节，当前长度为 {} 字节".format(len(key)))

    with open(input_path, "rb") as f_in:
        # 读取前 16 字节作为 nonce
        nonce = f_in.read(_GCM_NONCE_LENGTH)
        # 读取接下来的 16 字节作为认证标签 tag
        tag = f_in.read(_GCM_TAG_LENGTH)

        # 校验读取到的头部长度是否完整，避免文件格式不正确导致的异常
        if len(nonce) != _GCM_NONCE_LENGTH or len(tag) != _GCM_TAG_LENGTH:
            raise ValueError("加密文件格式不正确，无法解析出完整的 nonce 和 tag")

        # 创建 AES-GCM 模式的解密器
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

        # 分块读取剩余的密文数据并解密，写入输出文件
        with open(output_path, "wb") as f_out:
            while True:
                chunk = f_in.read(_CHUNK_SIZE)
                if not chunk:
                    break
                f_out.write(cipher.decrypt(chunk))

        # 使用认证标签校验数据完整性与真实性；若数据被篡改或密钥错误，此处会抛出异常
        cipher.verify(tag)


if __name__ == "__main__":
    # 简单的命令行使用示例：
    #   加密: python aes_utils.py encrypt <输入文件> <输出文件> <密钥文件>
    #   解密: python aes_utils.py decrypt <输入文件> <输出文件> <密钥文件>
    #   生成密钥: python aes_utils.py genkey <密钥输出文件>
    import sys

    if len(sys.argv) < 2:
        print("用法:")
        print("  生成密钥: python aes_utils.py genkey <密钥输出文件>")
        print("  加密文件: python aes_utils.py encrypt <输入文件> <输出文件> <密钥文件>")
        print("  解密文件: python aes_utils.py decrypt <输入文件> <输出文件> <密钥文件>")
        sys.exit(1)

    action = sys.argv[1]

    if action == "genkey":
        key_path = sys.argv[2]
        new_key = generate_aes_key()
        with open(key_path, "wb") as f:
            f.write(new_key)
        print("已生成 256 位 AES 密钥并保存至: {}".format(key_path))

    elif action == "encrypt":
        in_path, out_path, key_path = sys.argv[2], sys.argv[3], sys.argv[4]
        with open(key_path, "rb") as f:
            aes_key = f.read()
        encrypt_file(in_path, out_path, aes_key)
        print("文件加密完成: {} -> {}".format(in_path, out_path))

    elif action == "decrypt":
        in_path, out_path, key_path = sys.argv[2], sys.argv[3], sys.argv[4]
        with open(key_path, "rb") as f:
            aes_key = f.read()
        decrypt_file(in_path, out_path, aes_key)
        print("文件解密完成: {} -> {}".format(in_path, out_path))

    else:
        print("未知操作: {}".format(action))
        sys.exit(1)