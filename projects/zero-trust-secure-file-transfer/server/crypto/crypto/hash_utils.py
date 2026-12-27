# -*- coding: utf-8 -*-
"""
哈希工具模块
------------
本模块基于 pycryptodome 库实现文件的 SHA-256 哈希计算与校验功能。

注意事项：
1. 本模块不使用 pickle 模块，避免反序列化带来的安全风险。
2. 本模块不包含任何硬编码的密钥或敏感信息。
"""

from Crypto.Hash import SHA256

# 每次读取文件的块大小（字节），用于分块读取大文件，避免一次性读入内存导致内存溢出
_CHUNK_SIZE = 65536  # 64KB


def calculate_sha256(file_path):
    """
    计算指定文件的 SHA-256 哈希值。

    功能说明：
        以二进制方式分块读取文件内容，逐块更新 SHA-256 哈希对象，
        最终计算得到整个文件内容的哈希值，并以十六进制字符串形式返回。

    参数：
        file_path (str): 待计算哈希值的文件路径。

    返回值：
        str: 文件内容的 SHA-256 哈希值，以小写十六进制字符串表示。

    异常：
        FileNotFoundError: 当指定的文件不存在时抛出。
        IsADirectoryError / OSError: 当路径不是有效文件或读取失败时抛出。
    """
    # 创建 SHA-256 哈希对象
    sha256_hash = SHA256.new()

    # 以二进制模式打开文件，分块读取，避免大文件占用过多内存
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(_CHUNK_SIZE)
            if not chunk:
                break
            # 使用读取到的数据块更新哈希对象的状态
            sha256_hash.update(chunk)

    # 返回十六进制字符串形式的哈希值
    return sha256_hash.hexdigest()


def verify_hash(file_path, expected_hash):
    """
    验证指定文件的 SHA-256 哈希值是否与预期哈希值一致。

    功能说明：
        调用 calculate_sha256 计算文件的实际哈希值，
        并与传入的预期哈希值进行不区分大小写的比较，
        用于校验文件完整性（例如判断文件是否被篡改或损坏）。

    参数：
        file_path (str): 待校验的文件路径。
        expected_hash (str): 预期的 SHA-256 哈希值（十六进制字符串）。

    返回值：
        bool: 若文件的实际哈希值与预期哈希值一致，返回 True；否则返回 False。
    """
    # 计算文件的实际 SHA-256 哈希值
    actual_hash = calculate_sha256(file_path)

    # 统一转换为小写后再比较，避免大小写差异导致误判
    return actual_hash.lower() == expected_hash.lower()


if __name__ == "__main__":
    # 简单的命令行使用示例：
    # python hash_utils.py <文件路径> [预期哈希值]
    import sys

    if len(sys.argv) < 2:
        print("用法: python hash_utils.py <文件路径> [预期哈希值]")
        sys.exit(1)

    target_file = sys.argv[1]
    result_hash = calculate_sha256(target_file)
    print("文件 SHA-256 哈希值: {}".format(result_hash))

    if len(sys.argv) >= 3:
        expected = sys.argv[2]
        is_valid = verify_hash(target_file, expected)
        print("哈希校验结果: {}".format("通过" if is_valid else "不通过"))
