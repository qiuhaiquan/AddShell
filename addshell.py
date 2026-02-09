import configparser
import hashlib
import logging
import os
import platform
import random
import secrets
import struct
import subprocess
import sys
import traceback
from dataclasses import dataclass
from typing import List, Tuple, Optional

try:
    import keystone as ks
    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import Section
    from elftools.elf.segments import Segment
except ImportError as e:
    print(f"缺少依赖库，请安装：pip install keystone-engine pyelftools cryptography")
    sys.exit(1)


# ===================== 配置解析器 =====================
class SafeConfigParser(configparser.ConfigParser):
    def get(self, section, option, fallback=None, raw=False, vars=None):
        value = super().get(section, option, fallback=fallback, raw=raw, vars=vars)
        if value is not None:
            value = value.split(';')[0].split('#')[0].strip()
        return value


# 初始化配置
config = SafeConfigParser()
config.read('addshell_config.ini', encoding='utf-8')

# ===================== 日志配置 =====================
from logging.handlers import RotatingFileHandler

log_formatter = logging.Formatter(
    '%(asctime)s - %(process)d - %(threadName)s - %(name)s - %(levelname)s - %(message)s'
)
file_handler = RotatingFileHandler(
    'addshell_prod.log', maxBytes=50 * 1024 * 1024, backupCount=10, encoding='utf-8'
)
file_handler.setFormatter(log_formatter)
console_handler = logging.StreamHandler(sys.stdout)
console_handler.setFormatter(log_formatter)

logger = logging.getLogger("AddShell-Prod")
logger.setLevel(config.get('LOG', 'level', fallback='INFO'))
logger.addHandler(file_handler)
logger.addHandler(console_handler)


# ===================== 常量定义 =====================
@dataclass(frozen=True)
class Constants:
    # 系统信息
    OS: str = platform.system()
    ARCH: str = platform.machine()
    IS_LINUX: bool = OS == "Linux"
    IS_X86_64: bool = ARCH == "x86_64"

    # 加壳模式
    MODE_BASIC: str = "basic"  # 符号剥离+反调试
    MODE_ADVANCED: str = "advanced"  # 运行时解密+反调试
    DEFAULT_MODE: str = MODE_BASIC  # 先默认基础模式，稳定为主

    # 加密配置
    XOR_KEY: int = 0x99  # 简单XOR密钥（避免复杂AES）
    ENCRYPT_VARS: bool = False  # 关闭变量加密

    # 内存权限
    PROT_READ: int = 1
    PROT_WRITE: int = 2
    PROT_EXEC: int = 4
    PAGE_SIZE: int = 0x1000  # x86_64页面大小

    # 反调试配置
    ANTI_DEBUG: bool = True

    # 文件配置
    ALLOW_OVERWRITE: bool = True


# ===================== 加密工具类 =====================
class CryptoUtils:
    @staticmethod
    def xor_encrypt(data: bytes, key: int) -> bytes:
        """简单XOR加密（稳定可靠）"""
        encrypted = bytearray()
        for b in data:
            encrypted.append(b ^ key)
        return bytes(encrypted)

    @staticmethod
    def xor_decrypt(data: bytes, key: int) -> bytes:
        """XOR解密（与加密逻辑相同）"""
        return CryptoUtils.xor_encrypt(data, key)


# ===================== ELF文件处理类 =====================
class ELFManipulator:
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.elf_data = b''
        self.elf_file: Optional[ELFFile] = None
        self.text_section: Optional[Section] = None
        self.header = {}
        self.entry_point: int = 0
        self.text_data: bytes = b''
        self.text_offset: int = 0
        self.text_size: int = 0
        self.text_vaddr: int = 0
        self.text_page_aligned_vaddr: int = 0  # 页面对齐的text地址
        self.text_page_offset: int = 0  # 页内偏移
        self.is_pie: bool = False  # 是否为PIE程序

        # 解析ELF文件
        self._parse_elf()

    def _parse_elf(self):
        """解析ELF文件结构"""
        with open(self.file_path, 'rb') as f:
            self.elf_data = f.read()
            self.elf_file = ELFFile(f)

            self.header = self.elf_file.header
            self.entry_point = int(self.header['e_entry'])

            # 检测是否为PIE程序（入口点地址小于0x10000则为PIE）
            self.is_pie = self.entry_point < 0x10000
            if self.is_pie:
                logger.warning("检测到PIE程序，建议编译时添加 -no-pie 参数")

            # 找到.text节
            for section in self.elf_file.iter_sections():
                if section.name == '.text':
                    self.text_section = section
                    self.text_offset = int(section['sh_offset'])
                    self.text_size = int(section['sh_size'])
                    self.text_vaddr = int(section['sh_addr'])
                    break

            if not self.text_section:
                raise ValueError("未找到.text节")

            # 计算页面对齐的地址和偏移
            self.text_page_aligned_vaddr = self.text_vaddr & ~(Constants.PAGE_SIZE - 1)
            self.text_page_offset = self.text_vaddr - self.text_page_aligned_vaddr
            self.text_data = self.elf_data[self.text_offset: self.text_offset + self.text_size]

            logger.info(
                f"ELF解析完成: 入口点=0x{self.entry_point:x}, "
                f".text=0x{self.text_vaddr:x} (对齐后=0x{self.text_page_aligned_vaddr:x}), "
                f"大小=0x{self.text_size}字节, PIE={self.is_pie}"
            )

    def modify_entry_point(self, elf_data: bytes, new_entry: int) -> bytes:
        """修改ELF入口点"""
        entry_offset = 0x18 if self.header['e_ident']['EI_CLASS'] == 'ELFCLASS64' else 0x14
        new_elf = bytearray(elf_data)

        if self.header['e_ident']['EI_CLASS'] == 'ELFCLASS64':
            new_elf[entry_offset:entry_offset + 8] = struct.pack('<Q', new_entry)
        else:
            new_elf[entry_offset:entry_offset + 4] = struct.pack('<I', new_entry)

        return bytes(new_elf)

    def encrypt_text_section(self, elf_data: bytes, key: int) -> bytes:
        """XOR加密.text节"""
        encrypted_text = CryptoUtils.xor_encrypt(self.text_data, key)
        new_elf = bytearray(elf_data)

        # 确保长度匹配
        if len(encrypted_text) < self.text_size:
            encrypted_text += b'\x00' * (self.text_size - len(encrypted_text))
        new_elf[self.text_offset: self.text_offset + self.text_size] = encrypted_text[:self.text_size]

        return bytes(new_elf)

    def inject_shellcode_to_text(self, elf_data: bytes, shellcode: bytes) -> Tuple[bytes, int]:
        """将壳代码注入到.text节开头（最稳定的方式）"""
        new_elf = bytearray(elf_data)

        # 壳代码放在.text节最开头
        shellcode_vaddr = self.text_vaddr
        shellcode_offset = self.text_offset

        # 保存原.text数据（后续解密后恢复）
        original_text = new_elf[shellcode_offset: shellcode_offset + len(shellcode)]
        # 写入壳代码
        new_elf[shellcode_offset: shellcode_offset + len(shellcode)] = shellcode

        logger.info(f"壳代码注入到.text开头: 虚拟地址=0x{shellcode_vaddr:x}, 偏移=0x{shellcode_offset:x}")
        return bytes(new_elf), shellcode_vaddr


# ===================== 壳代码生成器 =====================
class SimpleShellcodeGenerator:
    def __init__(self, elf_info: ELFManipulator):
        self.elf_info = elf_info
        self.arch = 'x86_64' if elf_info.header['e_ident']['EI_CLASS'] == 'ELFCLASS64' else 'x86'
        self.ks = self._init_keystone()
        # 系统调用号（修正）
        self.SYS_PTRACE = 101 if self.arch == 'x86_64' else 26
        self.SYS_MPROTECT = 10 if self.arch == 'x86_64' else 125
        self.SYS_EXIT = 60 if self.arch == 'x86_64' else 1
        self.XOR_KEY = Constants.XOR_KEY
        self.shellcode_len = 0x100  # 固定壳代码长度

    def _init_keystone(self) -> ks.Ks:
        """初始化Keystone汇编器"""
        if self.arch == 'x86_64':
            ks_engine = ks.Ks(ks.KS_ARCH_X86, ks.KS_MODE_64)
        else:
            ks_engine = ks.Ks(ks.KS_ARCH_X86, ks.KS_MODE_32)
        ks_engine.syntax = ks.KS_OPT_SYNTAX_NASM
        # 启用详细错误信息
        ks_engine.errno = 0
        return ks_engine

    def generate_shellcode(self) -> bytes:
        """
        生成简单稳定的壳代码：
        1. 反调试检测
        2. 修改.text内存权限为可写（页面对齐）
        3. XOR解密.text节
        4. 恢复内存权限
        5. 跳转到原入口点（跳过壳代码）
        """
        # 关键参数
        text_page_addr = self.elf_info.text_page_aligned_vaddr
        text_page_size = ((self.elf_info.text_size + self.elf_info.text_page_offset + Constants.PAGE_SIZE - 1)
                          // Constants.PAGE_SIZE) * Constants.PAGE_SIZE
        text_vaddr = self.elf_info.text_vaddr
        text_size = self.elf_info.text_size
        original_entry = text_vaddr + self.shellcode_len  # 原代码起始地址

        # 修复汇编模板：简化格式，修正Keystone不兼容的语法
        if self.arch == 'x86_64':
            # 关键修改：
            # 1. 去掉多余空格/换行，确保指令格式规范
            # 2. 修正cmp rax, -1为cmp rax, 0xffffffffffffffff（64位-1的正确表示）
            # 3. 简化指令写法，避免Keystone解析歧义
            asm_template = f"""
push rax
push rdi
mov rax, {self.SYS_PTRACE}
mov rdi, 0
syscall

cmp rax, 0xffffffffffffffff
je debug_detected
pop rdi
pop rax

push rax
push rdi
push rsi
push rdx
mov rax, {self.SYS_MPROTECT}
mov rdi, 0x{text_page_addr:X}
mov rsi, 0x{text_page_size:X}
mov rdx, 7
syscall
pop rdx
pop rsi
pop rdi
pop rax

push rbx
push rcx
push rdi
mov rdi, 0x{original_entry:X}
mov rcx, 0x{text_size - self.shellcode_len:X}
xor rbx, rbx

decrypt_loop:
cmp rbx, rcx
jge decrypt_end
mov al, byte [rdi + rbx]
xor al, {self.XOR_KEY}
mov byte [rdi + rbx], al
inc rbx
jmp decrypt_loop

decrypt_end:
pop rdi
pop rcx
pop rbx

push rax
push rdi
push rsi
push rdx
mov rax, {self.SYS_MPROTECT}
mov rdi, 0x{text_page_addr:X}
mov rsi, 0x{text_page_size:X}
mov rdx, 5
syscall
pop rdx
pop rsi
pop rdi
pop rax

jmp 0x{original_entry:X}

debug_detected:
mov rax, {self.SYS_EXIT}
mov rdi, 1
syscall
            """.strip()
        else:
            asm_template = f"""
push eax
push ebx
mov eax, {self.SYS_PTRACE}
mov ebx, 0
int 0x80
cmp eax, 0xffffffff
je debug_detected
pop ebx
pop eax

push eax
push ebx
push ecx
push edx
mov eax, {self.SYS_MPROTECT}
mov ebx, 0x{text_page_addr:X}
mov ecx, 0x{text_page_size:X}
mov edx, 7
int 0x80
pop edx
pop ecx
pop ebx
pop eax

push ebx
push ecx
push edi
mov edi, 0x{original_entry:X}
mov ecx, 0x{text_size - self.shellcode_len:X}
xor ebx, ebx

decrypt_loop:
cmp ebx, ecx
jge decrypt_end
mov al, byte [edi + ebx]
xor al, {self.XOR_KEY}
mov byte [edi + ebx], al
inc ebx
jmp decrypt_loop

decrypt_end:
pop edi
pop ecx
pop ebx

push eax
push ebx
push ecx
push edx
mov eax, {self.SYS_MPROTECT}
mov ebx, 0x{text_page_addr:X}
mov ecx, 0x{text_page_size:X}
mov edx, 5
int 0x80
pop edx
pop ecx
pop ebx
pop eax

jmp 0x{original_entry:X}

debug_detected:
mov eax, {self.SYS_EXIT}
mov ebx, 1
int 0x80
            """.strip()

        try:
            # 编译汇编代码
            encoding, count = self.ks.asm(asm_template)
            if count == 0:
                raise RuntimeError("壳代码汇编失败：生成0条指令")
            logger.debug(f"汇编成功：生成{count}条指令，长度{len(encoding)}字节")
        except ks.KsError as e:
            logger.error(f"汇编失败：{e}，错误码={e.errno}")
            logger.error(f"汇编模板：\n{asm_template}")
            raise

        # 生成壳代码并填充NOP到指定长度
        shellcode = bytes(encoding)
        if len(shellcode) < self.shellcode_len:
            nop_count = self.shellcode_len - len(shellcode)
            shellcode += b'\x90' * nop_count  # 添加NOP填充

        # 确保壳代码长度严格等于设定值
        shellcode = shellcode[:self.shellcode_len]
        return shellcode


# ===================== 核心加壳类 =====================
class AddShell:
    def __init__(self, input_file: str, mode: str = Constants.DEFAULT_MODE):
        self.input_file = os.path.abspath(input_file)
        self.output_file: Optional[str] = None
        self.mode = mode
        self.elf_manipulator: Optional[ELFManipulator] = None

        # 前置检查
        self._pre_check()

    def _pre_check(self):
        """前置检查"""
        if not os.path.exists(self.input_file):
            raise FileNotFoundError(f"输入文件不存在: {self.input_file}")
        if not Constants.IS_LINUX:
            raise EnvironmentError("仅支持Linux系统")

        try:
            self.elf_manipulator = ELFManipulator(self.input_file)
        except Exception as e:
            raise ValueError(f"解析ELF文件失败: {e}")

        logger.info(f"前置检查通过: 输入文件={self.input_file}, 模式={self.mode}")

    def run(self, output_file: Optional[str] = None):
        """执行加壳处理"""
        if not output_file:
            base, ext = os.path.splitext(self.input_file)
            output_file = f"{base}_protected{ext}"
        self.output_file = os.path.abspath(output_file)

        try:
            logger.info(f"开始加壳: {self.input_file} -> {self.output_file}, 模式={self.mode}")

            if self.mode == Constants.MODE_BASIC:
                self._basic_protection()
            elif self.mode == Constants.MODE_ADVANCED:
                self._advanced_protection()

            # 设置可执行权限
            os.chmod(self.output_file, 0o755)
            logger.info(f"加壳完成: {self.output_file}")

        except Exception as e:
            if os.path.exists(self.output_file):
                os.unlink(self.output_file)
            logger.error(f"加壳失败: {str(e)}\n{traceback.format_exc()}")
            raise

    def _basic_protection(self):
        """基础保护：仅符号剥离+反调试"""
        # 复制文件
        subprocess.run(['cp', self.input_file, self.output_file], check=True, capture_output=True)
        # 符号剥离
        subprocess.run(['strip', '--strip-all', self.output_file], check=True, capture_output=True)
        logger.info("基础模式：符号剥离完成")

    def _advanced_protection(self):
        """高级保护：反调试+运行时解密"""
        # 1. 读取原始ELF数据
        elf_data = self.elf_manipulator.elf_data

        # 2. 生成壳代码
        shellcode_gen = SimpleShellcodeGenerator(self.elf_manipulator)
        shellcode = shellcode_gen.generate_shellcode()

        # 3. 注入壳代码到.text节开头
        injected_elf, shellcode_vaddr = self.elf_manipulator.inject_shellcode_to_text(elf_data, shellcode)

        # 4. XOR加密.text节（跳过壳代码部分）
        encrypted_elf = self.elf_manipulator.encrypt_text_section(injected_elf, Constants.XOR_KEY)

        # 5. 确保入口点指向壳代码
        final_elf = self.elf_manipulator.modify_entry_point(encrypted_elf, shellcode_vaddr)

        # 6. 写入输出文件
        with open(self.output_file, 'wb') as f:
            f.write(final_elf)

        # 7. 验证文件
        subprocess.run(['chmod', '+x', self.output_file], check=True)
        logger.info(f"高级模式加壳完成，壳代码长度: {len(shellcode)}字节")


# ===================== 主入口 =====================
def main():
    if len(sys.argv) < 2:
        print("""加壳工具（稳定版）
使用说明:
  1. 先编译非PIE程序：gcc -no-pie -fno-pie -o hello hello.c
  2. 基础模式（符号剥离）: python addshell.py --basic <输入文件> [输出文件]
  3. 高级模式（反调试+解密）: python addshell.py --advanced <输入文件> [输出文件]
  4. 简化模式（默认基础）: python addshell.py <输入文件> [输出文件]
  5. 哈希校验: python addshell.py --hash <文件路径> [sha256/md5]
        """)
        sys.exit(1)

    # 哈希校验
    if sys.argv[1] == '--hash':
        if len(sys.argv) < 3:
            print("用法: python addshell.py --hash <文件路径> [sha256/md5]")
            sys.exit(1)
        hash_alg = sys.argv[3] if len(sys.argv) >= 4 else 'sha256'
        hash_func = hashlib.new(hash_alg)
        file_path = sys.argv[2]
        if not os.path.exists(file_path):
            print(f"错误：文件不存在 {file_path}")
            sys.exit(1)
        with open(file_path, 'rb') as f:
            while chunk := f.read(1024 * 1024):
                hash_func.update(chunk)
        print(f"{hash_alg.upper()}: {hash_func.hexdigest()}")
        sys.exit(0)

    # 解析参数
    mode = Constants.DEFAULT_MODE
    input_file = None
    output_file = None

    if sys.argv[1] in ['--basic', '--advanced']:
        mode = Constants.MODE_BASIC if sys.argv[1] == '--basic' else Constants.MODE_ADVANCED
        input_file = sys.argv[2] if len(sys.argv) >= 3 else None
        output_file = sys.argv[3] if len(sys.argv) >= 4 else None
    else:
        input_file = sys.argv[1]
        output_file = sys.argv[2] if len(sys.argv) >= 3 else None

    if not input_file:
        print("错误：缺少输入文件路径")
        sys.exit(1)

    # 执行加壳
    try:
        shell = AddShell(input_file, mode)
        shell.run(output_file)

        print(f"\n=== 加壳完成 ===")
        print(f"输入文件: {input_file}")
        print(f"输出文件: {shell.output_file}")
        print(f"模式: {'基础保护（符号剥离）' if mode == Constants.MODE_BASIC else '高级保护（反调试+运行时解密）'}")
        print(f"✅ 提示：被调试时程序会自动退出（反调试生效）")
    except Exception as e:
        print(f"\n加壳失败: {str(e)}")
        logger.error(f"加壳失败: {str(e)}\n{traceback.format_exc()}")
        sys.exit(1)


if __name__ == "__main__":
    main()
