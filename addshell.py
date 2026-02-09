from capstone import *
import os
import Error
import struct


class file_unknown(Error):
    def __init__(self,message):
        self.supper(message)

class add_shell:
    def __init__(self,file_name):
        #判断文件存在
        if not os.path.isfile(file_name):
            raise(file_unknown("isn't a file"))
        else:
            self.file_name = file_name
    def _get_arch(self):
        #读取头部
        with open(self.file_name,'rb') as f:
            header = f.read(1024)
        #判断elf或pe
        if len(header) >= 4 and header[:4] == b'\x7fELF':
            endian = header[5]
            #判断大端序或小端序
            if endian == 1:
                e_machine = struct.unpack('<H', header[0x12:0x14])[0]
            elif endian == 2:
                e_machine = struct.unpack('<H', header[0x12:0x14])[0]
            else:
                raise(file_unknown('Unknow Endian'))
