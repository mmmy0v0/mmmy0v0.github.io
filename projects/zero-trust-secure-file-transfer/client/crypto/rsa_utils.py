# -*- coding: utf-8 -*-
"""
RSA 密钥管理模块
----------------
本模块基于 pycryptodome 库的 RSA 模块实现 RSA 密钥对的生成、
加密保存、加载以及公钥的保存与加载功能。

注意事项：
1. 本模块不使用 pickle 模块，避免反序列化带来的安全风险。
2. 密钥和密码均不硬编码，全部通过函数参数传入，由调用方负责生成、保管和分发。
3. 私钥文件使用密码进行 PEM 加密保存（PKCS#8 格式，AES 加密保护），
   防止私钥以明文形式落盘。
"""

from Crypto.PublicKey import RSA

# RSA 密钥长度（位），2048 位是目前推荐的安全强度
_RSA_KEY_SIZE = 2048


def generate_rsa_keypair():
    """
    生成一个 2048 位的 RSA 密钥对。

    功能说明：
        使用 pycryptodome 提供的密码学安全随机数生成器生成 RSA 密钥对，
        并分别导出私钥和公钥为 PEM 格式的字节串。

    参数：
        无。

    返回值：
        tuple: (private_key, public_key)
            private_key (bytes): PEM 格式的 RSA 私钥（未加密）。
            public_key (bytes): PEM 格式的 RSA 公钥。
    """
    # 生成指定长度的 RSA 密钥对
    key = RSA.generate(_RSA_KEY_SIZE)

    # 导出未加密的 PEM 格式私钥
    private_key = key.export_key()

    # 导出 PEM 格式公钥
    public_key = key.publickey().export_key()

    return private_key, public_key


def save_private_key(private_key, file_path, password):
    """
    将 RSA 私钥使用密码加密后保存到文件（PEM 加密格式）。

    功能说明：
        使用传入的密码对私钥进行加密（PKCS#8 格式，采用
        PBKDF2 + AES 的方式对私钥进行保护），并将加密后的
        PEM 内容写入指定文件，防止私钥以明文形式泄露。

    参数：
        private_key (bytes 或 str): 待保存的 RSA 私钥（PEM 格式，未加密），
            通常来自 generate_rsa_keypair 的返回值。
        file_path (str): 加密后私钥的保存路径。
        password (str): 用于加密私钥的密码，由调用方提供，不得硬编码。

    返回值：
        无。加密后的私钥直接写入 file_path 指定的文件。
    """
    # 将私钥内容导入为 RSA 密钥对象，便于重新导出为加密格式
    key = RSA.import_key(private_key)

    # 使用密码对私钥进行加密导出：
    #   pkcs=8 表示使用 PKCS#8 格式；
    #   protection 指定加密算法为 PBKDF2 密钥派生 + AES-128-CBC 加密。
    encrypted_private_key = key.export_key(
        passphrase=password,
        pkcs=8,
        protection="PBKDF2WithHMAC-SHA1AndAES128-CBC",
    )

    # 将加密后的私钥内容以二进制方式写入文件
    with open(file_path, "wb") as f:
        f.write(encrypted_private_key)


def load_private_key(file_path, password):
    """
    从加密文件中加载 RSA 私钥。

    功能说明：
        读取由 save_private_key 保存的加密 PEM 文件，
        使用传入的密码对其进行解密，还原出 RSA 私钥对象。

    参数：
        file_path (str): 加密私钥文件的路径。
        password (str): 用于解密私钥的密码，须与保存时使用的密码一致。

    返回值：
        RSA.RsaKey: 解密还原后的 RSA 私钥对象（pycryptodome 的密钥对象），
            可直接用于签名、解密等操作，也可通过 export_key() 导出为 PEM 格式。

    异常：
        ValueError: 当密码错误或文件内容损坏导致无法解密时抛出。
        FileNotFoundError: 当 file_path 指定的文件不存在时抛出。
    """
    # 以二进制方式读取加密的私钥文件内容
    with open(file_path, "rb") as f:
        encrypted_private_key = f.read()

    # 使用密码导入并解密私钥，返回 RSA 密钥对象
    private_key = RSA.import_key(encrypted_private_key, passphrase=password)

    return private_key


def save_public_key(public_key, file_path):
    """
    将 RSA 公钥保存到文件。

    功能说明：
        将传入的公钥（PEM 格式字节串或字符串，也可以是 RSA 密钥对象）
        以 PEM 格式写入指定文件。公钥本身不含敏感信息，无需加密保存。

    参数：
        public_key (bytes、str 或 RSA.RsaKey): 待保存的 RSA 公钥，
            通常来自 generate_rsa_keypair 的返回值。
        file_path (str): 公钥的保存路径。

    返回值：
        无。公钥内容直接写入 file_path 指定的文件。
    """
    # 若传入的是 RSA 密钥对象，则先导出为 PEM 格式字节串
    if hasattr(public_key, "export_key"):
        public_key_data = public_key.export_key()
    elif isinstance(public_key, str):
        # 若传入的是字符串，转换为字节串后再写入
        public_key_data = public_key.encode("utf-8")
    else:
        public_key_data = public_key

    # 以二进制方式将公钥内容写入文件
    with open(file_path, "wb") as f:
        f.write(public_key_data)


def load_public_key(file_path):
    """
    从文件加载 RSA 公钥。

    功能说明：
        读取由 save_public_key 保存的 PEM 格式公钥文件，
        并解析为 RSA 公钥对象。

    参数：
        file_path (str): 公钥文件的路径。

    返回值：
        RSA.RsaKey: 解析得到的 RSA 公钥对象（pycryptodome 的密钥对象），
            可直接用于加密、验签等操作，也可通过 export_key() 导出为 PEM 格式。

    异常：
        FileNotFoundError: 当 file_path 指定的文件不存在时抛出。
        ValueError: 当文件内容不是有效的 RSA 公钥时抛出。
    """
    # 以二进制方式读取公钥文件内容
    with open(file_path, "rb") as f:
        public_key_data = f.read()

    # 解析为 RSA 公钥对象
    public_key = RSA.import_key(public_key_data)

    return public_key


if __name__ == "__main__":
    # 简单的命令行使用示例：
    #   生成并保存密钥对: python rsa_utils.py genkey <私钥文件> <公钥文件> <私钥密码>
    #   加载私钥测试:     python rsa_utils.py loadpriv <私钥文件> <私钥密码>
    #   加载公钥测试:     python rsa_utils.py loadpub <公钥文件>
    import sys

    if len(sys.argv) < 2:
        print("用法:")
        print("  生成密钥对: python rsa_utils.py genkey <私钥文件> <公钥文件> <私钥密码>")
        print("  加载私钥:   python rsa_utils.py loadpriv <私钥文件> <私钥密码>")
        print("  加载公钥:   python rsa_utils.py loadpub <公钥文件>")
        sys.exit(1)

    action = sys.argv[1]

    if action == "genkey":
        priv_path, pub_path, pwd = sys.argv[2], sys.argv[3], sys.argv[4]
        priv_key, pub_key = generate_rsa_keypair()
        save_private_key(priv_key, priv_path, pwd)
        save_public_key(pub_key, pub_path)
        print("已生成 2048 位 RSA 密钥对：")
        print("  加密私钥保存至: {}".format(priv_path))
        print("  公钥保存至: {}".format(pub_path))

    elif action == "loadpriv":
        priv_path, pwd = sys.argv[2], sys.argv[3]
        loaded_priv = load_private_key(priv_path, pwd)
        print("私钥加载成功，密钥长度: {} 位".format(loaded_priv.size_in_bits()))

    elif action == "loadpub":
        pub_path = sys.argv[2]
        loaded_pub = load_public_key(pub_path)
        print("公钥加载成功，密钥长度: {} 位".format(loaded_pub.size_in_bits()))

    else:
        print("未知操作: {}".format(action))
        sys.exit(1)
