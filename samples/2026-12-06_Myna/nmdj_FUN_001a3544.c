
void FUN_001a3544(long *param_1)

{
  undefined8 uVar1;
  ulong uVar2;
  
  if (DAT_0024cbe8 == 0) {
    uVar2 = 0;
    do {
      (&DAT_001fb6b0)[uVar2] = (&DAT_001fb6b0)[uVar2] ^ (&DAT_0010cb99)[uVar2 & 0x1f];
      uVar2 = uVar2 + 1;
    } while (uVar2 != 0x2c940);
    DAT_0024cbe8 = 1;
  }
  memset(&DAT_00227ff0,0,0x7e10);
  memset(&DAT_0022fe00,0,0x16b90);
  memset(&DAT_00246990,0,0x6258);
  uVar1 = (**(code **)(*param_1 + 0x30))(param_1,"com/nsahhwb/mnpdcud/Dwltfqpmqv");
  (**(code **)(*param_1 + 0x6b8))(param_1,uVar1,&PTR_s_classesIwccb_001f2288,1);
                    /* WARNING: Could not recover jumptable at 0x001a3638. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(*param_1 + 0xb8))(param_1,uVar1);
  return;
}

