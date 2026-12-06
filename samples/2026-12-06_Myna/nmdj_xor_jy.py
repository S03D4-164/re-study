# -*- coding: utf-8 -*-

#TODO write a description for this script
#@author 
#@category _NEW_
#@keybinding 
#@menupath 
#@toolbar 
#@runtime Jython

import jarray

mem = currentProgram.getMemory()
space = currentProgram.getAddressFactory().getDefaultAddressSpace()

data_addr = space.getAddress(0x001FB6B0)
key_addr = space.getAddress(0x0010CB99)
length = 0x2C940
key_len = 0x20  # 32 bytes

data_buf = jarray.zeros(length, 'b')
key_buf = jarray.zeros(key_len, 'b')

mem.getBytes(data_addr, data_buf)
mem.getBytes(key_addr, key_buf)

decoded_buf = jarray.zeros(length, 'b')
for i in range(length):
    d_val = data_buf[i] & 0xFF
    k_val = key_buf[i & 0x1F] & 0xFF
    x_val = d_val ^ k_val
    # 符号付き byte (-128..127) に戻す
    decoded_buf[i] = x_val - 256 if x_val >= 128 else x_val

tx_id = currentProgram.startTransaction("XOR Decrypt DAT_001fb6b0 (Jython)")
try:
    mem.setBytes(data_addr, decoded_buf)
    currentProgram.endTransaction(tx_id, True)
except Exception as e:
    currentProgram.endTransaction(tx_id, False)
    raise e

print("First 16 bytes (unsigned hex): %s" % "".join("%02x" % (b & 0xFF) for b in decoded_buf[:16]))