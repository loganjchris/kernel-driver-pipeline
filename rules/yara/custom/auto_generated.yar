
rule Auto_BYOVD_AsusBSItf_1_sys_b80285de {
    meta:
        description = "Auto-generated opcode signature for AsusBSItf_1.sys"
        sha256 = "b80285de358e5371919438ca3f194ac6f6a921bef40d11579b2e6231ce2b6517"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 68 ?? ?? ?? 41 8D ?? ?? 2B CE 0F 84 C1 ?? ?? ?? 2B CE 0F 84 5E ?? ?? ?? 2B CE 0F 84 BA ?? ?? ?? 2B CE }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_AsusBSItf_sys_44fa1d27 {
    meta:
        description = "Auto-generated opcode signature for AsusBSItf.sys"
        sha256 = "44fa1d275e58ce0b25b88164f1e7286b24ad46a5df49afa009100cf2c4279d33"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 68 ?? ?? ?? 41 8D ?? ?? 2B CE 0F 84 C1 ?? ?? ?? 2B CE 0F 84 5E ?? ?? ?? 2B CE 0F 84 BA ?? ?? ?? 2B CE }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_ASUSSAIO_sys_077174a6 {
    meta:
        description = "Auto-generated opcode signature for ASUSSAIO.sys"
        sha256 = "077174a62a1509a614c71bcb3e4127c4594f33260c1e732c915ea33f61d5e8ef"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3D 40 ?? ?? ?? 0F 84 4F ?? ?? ?? 3D 44 ?? ?? ?? 0F 84 36 ?? ?? ?? 3D 68 ?? ?? ?? 0F 84 FD ?? ?? ?? 3D 70 ?? ?? ?? 0F 84 A9 ?? ?? ?? 3D 74 ?? ?? ?? 0F 84 80 ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_1_sys_32ab7ed3 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_1.sys"
        sha256 = "32ab7ed356988fc3b153a414bf7ad6ed3319e8005a6b9685544e525b4da5e526"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_2_sys_116b3e7e {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_2.sys"
        sha256 = "116b3e7e39fcdc99f42e0c72d274596bc07152701092eda069a2d8b81518dcce"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_3_sys_dc31be84 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_3.sys"
        sha256 = "dc31be84f09671aa95c5c15ac0dd2ff5a5bae399b4756e81595c16549f0c9268"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_6_sys_c9eab2a2 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_6.sys"
        sha256 = "c9eab2a2c880d21d80002d6cccb5f05a848fd8367576ded310a71272bf04cb68"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_7_sys_034dc944 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_7.sys"
        sha256 = "034dc94469620ed716ae6db6ff34ee4e3df7dc15d8bd8288b97747435d13aa62"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_sys_315f5675 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a.sys"
        sha256 = "315f56751306b5e9e0bc9361427794dd06acfc624adb02d9b245f6d2bbb9f40d"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_8_sys_bfbbd8d8 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_8.sys"
        sha256 = "bfbbd8d82383d118204e5fab4e2965b1da334ee11c96ec512ac7368ad35fa645"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_1_sys_7cc556e2 {
    meta:
        description = "Auto-generated opcode signature for brcmplus_1.sys"
        sha256 = "7cc556e251dfc3b6328819f44cd23ef8f291159e6d504378810edeca61026195"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 D1 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 B9 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 A0 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 77 81 FA ?? ?? ?? ?? 74 65 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_ATSwpDrv_sys_132fd1b8 {
    meta:
        description = "Auto-generated opcode signature for ATSwpDrv.sys"
        sha256 = "132fd1b8f1a26e02579565f8434047f98e3e78f9850ce782b172a8e8e284bc4e"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 0F 87 97 ?? ?? ?? 81 FD ?? ?? ?? ?? 74 68 8B C5 2D 74 ?? ?? ?? 0F 84 17 ?? ?? ?? 83 E8 ?? 74 0E 83 E8 ?? 74 09 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_3_sys_96939262 {
    meta:
        description = "Auto-generated opcode signature for brcmplus_3.sys"
        sha256 = "9693926263f3c8f0caf262eb9322c95abb45ddb664be5b0fad083821e6d4f261"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 D1 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 B9 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 A0 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 77 81 FA ?? ?? ?? ?? 74 65 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_4_sys_df24d476 {
    meta:
        description = "Auto-generated opcode signature for brcmplus_4.sys"
        sha256 = "df24d4767bd29ab4b5fe955d690ebf92de44d2080d861d7448056139e76fb29f"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_5_sys_6976d926 {
    meta:
        description = "Auto-generated opcode signature for brcmplus_5.sys"
        sha256 = "6976d9267b78702f95fd4506fb3061e83659bc0412772964a55415ec65256853"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_bsitf_1_sys_517201d0 {
    meta:
        description = "Auto-generated opcode signature for bsitf_1.sys"
        sha256 = "517201d0f304c6644d79358f9cb587147bf71991923e15fe856f8dfb6731e58c"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 AD ?? ?? ?? 45 8D ?? ?? 41 2B ?? 0F 84 E0 ?? ?? ?? 41 2B ?? 0F 84 76 ?? ?? ?? 41 2B ?? 0F 84 D1 ?? ?? ?? 41 2B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_bsitf_2_sys_f743bec7 {
    meta:
        description = "Auto-generated opcode signature for bsitf_2.sys"
        sha256 = "f743bec7528848f6ae893eff849be21463dc78d2decfd7bcf50f165d2e03f1dd"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 65 ?? ?? ?? 41 8D ?? ?? 2B CE 0F 84 C3 ?? ?? ?? 2B CE 0F 84 60 ?? ?? ?? 2B CE 0F 84 BC ?? ?? ?? 2B CE }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_sys_feb59a73 {
    meta:
        description = "Auto-generated opcode signature for brcmplus.sys"
        sha256 = "feb59a7398788cb4e720cc7f48a5f85a491464114830faa9e5419d94055b6839"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_bsitf_sys_4f6dbdac {
    meta:
        description = "Auto-generated opcode signature for bsitf.sys"
        sha256 = "4f6dbdacac45fac1d0f3ae68cd5303bb79d3c4f12b5a8ed9e5d3c1fd66a5bd54"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 AD ?? ?? ?? 45 8D ?? ?? 41 2B ?? 0F 84 E0 ?? ?? ?? 41 2B ?? 0F 84 76 ?? ?? ?? 41 2B ?? 0F 84 D1 ?? ?? ?? 41 2B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_CorsairGamingAudio64_sys_a9be099b {
    meta:
        description = "Auto-generated opcode signature for CorsairGamingAudio64.sys"
        sha256 = "a9be099b7a5f590d95bfd4973d873e59d92b7e3560bf4f011f4d4eb8d0c7d92d"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 85 C0 79 15 89 47 ?? 48 83 ?? ?? ?? 33 D2 48 8B ?? FF 15 ?? ?? ?? ?? EB 42 48 85 ?? 74 14 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_DDDriver64Dcsa_1_sys_3077a0ea {
    meta:
        description = "Auto-generated opcode signature for DDDriver64Dcsa_1.sys"
        sha256 = "3077a0ea649d914cce40e2f84d31387b1790fd343264d8f8ac2e4802d1ba8633"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B CA 0F 87 45 ?? ?? ?? 0F 84 0E ?? ?? ?? 41 B8 ?? ?? ?? ?? 41 3B ?? 0F 84 CB ?? ?? ?? 41 B8 ?? ?? ?? ?? 41 3B ?? 0F 84 81 ?? ?? ?? 81 F9 ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_elxplus_1_sys_08641b71 {
    meta:
        description = "Auto-generated opcode signature for elxplus_1.sys"
        sha256 = "08641b71a84741c4c8ca2608dd24c5f8caa1f76d08317cd345a3ee9bbb766161"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 D1 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 B9 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 A0 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 77 81 FA ?? ?? ?? ?? 74 65 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_elxplus_3_sys_902f4c05 {
    meta:
        description = "Auto-generated opcode signature for elxplus_3.sys"
        sha256 = "902f4c05d6feb669e7f8f91b1e9904b1470df334aaf37ff45a86e6505b053c7a"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 D1 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 B9 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 A0 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 77 81 FA ?? ?? ?? ?? 74 65 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_elxplus_4_sys_4f6b7abb {
    meta:
        description = "Auto-generated opcode signature for elxplus_4.sys"
        sha256 = "4f6b7abbea49e752483603f9d63be9f32f3696301353ce210d11669088ffee03"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_elxplus_5_sys_52fc9efb {
    meta:
        description = "Auto-generated opcode signature for elxplus_5.sys"
        sha256 = "52fc9efb43c8e8535cff83a564fb958b4ac47a253c97bde81b6ea01cee3a6263"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_eWinIo64_1_sys_7f41bc42 {
    meta:
        description = "Auto-generated opcode signature for eWinIo64_1.sys"
        sha256 = "7f41bc42a672bd3c97a3d99e58e9eef050cafedb6362b4afdf0dbcbbc50f1f4e"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 9B ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 08 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 8C ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 18 48 8D ?? ?? ?? ?? ?? E8 ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_eWinIo64_sys_935a5e6f {
    meta:
        description = "Auto-generated opcode signature for eWinIo64.sys"
        sha256 = "935a5e6f452302c0ef1732d75f6d73e9eae8806ade83aec8f0d14b8e36902df3"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 9B ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 08 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 8C ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 18 48 8D ?? ?? ?? ?? ?? E8 ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_fbiosdrv_4_sys_327e2901 {
    meta:
        description = "Auto-generated opcode signature for fbiosdrv_4.sys"
        sha256 = "327e290141625c3e810d741ca106651c5a8eef5dfa6477acc5843d9d80dfc6fa"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 77 59 81 7C ?? ?? ?? ?? ?? ?? 0F 84 0E ?? ?? ?? 81 7C ?? ?? ?? ?? ?? ?? 0F 84 88 ?? ?? ?? 81 7C ?? ?? ?? ?? ?? ?? 0F 84 92 ?? ?? ?? 81 7C ?? ?? ?? ?? ?? ?? 0F 84 9C ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_fbiosdrv_6_sys_2b897fb7 {
    meta:
        description = "Auto-generated opcode signature for fbiosdrv_6.sys"
        sha256 = "2b897fb7344dab8e6cf50e9a29d11ae4452cb81410688c15fccb61350740ff5a"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 74 4A 41 83 ?? ?? 74 3D 41 83 ?? ?? 74 30 41 83 ?? ?? 74 23 41 83 ?? ?? 74 16 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_fpwinio_2_sys_ed0a23bf {
    meta:
        description = "Auto-generated opcode signature for fpwinio_2.sys"
        sha256 = "ed0a23bf76dca9e7fef2cacde30b3cecc95ab72538a76a6181d7ee692d18f195"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 2D ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 B2 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 C9 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 A7 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 19 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_FPWinIo_3_sys_85be339b {
    meta:
        description = "Auto-generated opcode signature for FPWinIo_3.sys"
        sha256 = "85be339b920309eb81c785ffac7903b69959674bad3002e5b9ad941c1b5b00ef"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 58 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 DD ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 F4 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 D2 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 44 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_fpwinio_5_sys_1635672b {
    meta:
        description = "Auto-generated opcode signature for fpwinio_5.sys"
        sha256 = "1635672b229d0a6256557fe89d8bea67c45bfca80846c596022df02a6a7a5f0c"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 2D ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 B2 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 C9 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 A7 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 19 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_LBAI_6_sys_b37c14b8 {
    meta:
        description = "Auto-generated opcode signature for LBAI_6.sys"
        sha256 = "b37c14b8a6642380ba105336888c111207b223af6db68c16de833b1f65c4d4d1"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 2D 00 ?? ?? ?? 74 2B 83 E8 ?? 74 19 83 F8 ?? 74 07 BF 02 ?? ?? ?? EB 27 48 8B ?? 48 8B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_LBAI_8_sys_c42ca207 {
    meta:
        description = "Auto-generated opcode signature for LBAI_8.sys"
        sha256 = "c42ca2076a4b83b675be3fcd5d95f9428073a3f6f5204cba34a6d3e23c198b00"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 2D 00 ?? ?? ?? 74 2B 83 E8 ?? 74 19 83 F8 ?? 74 07 BF 02 ?? ?? ?? EB 27 48 8B ?? 48 8B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_LBAI_sys_8a25a75f {
    meta:
        description = "Auto-generated opcode signature for LBAI.sys"
        sha256 = "8a25a75f82717ae59df41096a4c942bb96dbeeb2f8e02b47a7e68398409d84eb"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 2D 00 ?? ?? ?? 74 2B 83 E8 ?? 74 19 83 F8 ?? 74 07 BF 02 ?? ?? ?? EB 27 48 8B ?? 48 8B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_log1000_sys_8e1e03aa {
    meta:
        description = "Auto-generated opcode signature for log1000.sys"
        sha256 = "8e1e03aabb7d91ced4310eb5bb3101fe45a4d6f4bd03cdc7c6e6b4e9a03192f1"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 3B ?? 77 14 74 45 41 2B ?? 74 40 2B C2 74 3C 83 E8 ?? 74 37 2B C2 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_PBADRV64_sys_f6cb6c4b {
    meta:
        description = "Auto-generated opcode signature for PBADRV64.sys"
        sha256 = "f6cb6c4b5b206e75bc8eb125363b1a095ba24fcc997a10605d59fce44ba8651c"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 3B ?? 0F 87 88 ?? ?? ?? 0F 84 60 ?? ?? ?? 41 B9 ?? ?? ?? ?? 41 3B ?? 0F 87 9C ?? ?? ?? 0F 84 7C ?? ?? ?? 2D 00 ?? ?? ?? 0F 84 57 ?? ?? ?? 83 E8 ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_PCIe_FBR01_sys_c026b01d {
    meta:
        description = "Auto-generated opcode signature for PCIe-FBR01.sys"
        sha256 = "c026b01d384042308cc61290efc82da0704587eba5735e128037bf4f497c4118"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 EA ?? ?? ?? ?? 0F 84 CE ?? ?? ?? 81 EA ?? ?? ?? ?? 0F 84 81 ?? ?? ?? 81 EA ?? ?? ?? ?? 74 7E 81 EA ?? ?? ?? ?? 74 4E 83 EA ?? 74 29 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_Plx6000_NT_sys_2b302764 {
    meta:
        description = "Auto-generated opcode signature for Plx6000_NT.sys"
        sha256 = "2b302764c7317fd08ebdd05e14aa1b6679863e192b6b133a1f5b550b1659b89b"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 83 3D ?? ?? ?? ?? ?? 74 37 8B 84 ?? ?? ?? ?? ?? 89 44 ?? ?? 44 0F ?? ?? ?? ?? 48 8B ?? ?? ?? 44 0F ?? ?? ?? 48 8B ?? ?? ?? 0F B6 50 ?? 48 8B ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_Plx8000_NT_sys_24079671 {
    meta:
        description = "Auto-generated opcode signature for Plx8000_NT.sys"
        sha256 = "24079671dba8bda0ef405ffe33beadf7ef77e9b6fa6697b5445f4c715443ca5b"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 77 48 81 7C ?? ?? ?? ?? ?? ?? 0F 84 33 ?? ?? ?? 8B 44 ?? ?? 2D 00 ?? ?? ?? 89 44 ?? ?? 81 7C ?? ?? ?? ?? ?? ?? 0F 87 E1 ?? ?? ?? 8B 44 ?? ?? 48 8D ?? ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_PlxSvc_2_sys_14b9e640 {
    meta:
        description = "Auto-generated opcode signature for PlxSvc_2.sys"
        sha256 = "14b9e640fa7f09d5b3bed7852defccb1ac1f89f49971db4d4b4599acbbedfeb9"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C8 77 18 74 61 8B C1 41 2B ?? 74 5A 83 E8 ?? 74 55 83 E8 ?? 74 50 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_WinIo64_sys_c4a65722 {
    meta:
        description = "Auto-generated opcode signature for WinIo64.sys"
        sha256 = "c4a657226ccf745b8f1c113888de8063157db157acfd58c86192d15a59a35ecd"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 75 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 E2 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 55 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 C1 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 70 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_QIOMem_sys_6fc84fed {
    meta:
        description = "Auto-generated opcode signature for QIOMem.sys"
        sha256 = "6fc84fed46336559a6c5e7731d1abc81059893c4a1042e07c04d389e46617338"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 2D 30 ?? ?? ?? 74 05 83 E8 ?? 75 3B 8D 87 ?? ?? ?? ?? 50 6A 01 53 FF 15 ?? ?? ?? ?? 85 C0 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_rtbth_sys_bc2c37da {
    meta:
        description = "Auto-generated opcode signature for rtbth.sys"
        sha256 = "bc2c37da8ee837aaad790bc002a63c93a82470302133dcc4b6ba07e477f09346"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 44 3B ?? 77 71 74 6A 41 8B ?? 2D 02 ?? ?? ?? 74 50 2D FE ?? ?? ?? 74 2B 83 E8 ?? 74 26 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_AsusBSItf_1_sys_b80285de {
    meta:
        description = "Auto-generated opcode signature for AsusBSItf_1.sys"
        sha256 = "b80285de358e5371919438ca3f194ac6f6a921bef40d11579b2e6231ce2b6517"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 68 ?? ?? ?? 41 8D ?? ?? 2B CE 0F 84 C1 ?? ?? ?? 2B CE 0F 84 5E ?? ?? ?? 2B CE 0F 84 BA ?? ?? ?? 2B CE }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_AsusBSItf_sys_44fa1d27 {
    meta:
        description = "Auto-generated opcode signature for AsusBSItf.sys"
        sha256 = "44fa1d275e58ce0b25b88164f1e7286b24ad46a5df49afa009100cf2c4279d33"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 68 ?? ?? ?? 41 8D ?? ?? 2B CE 0F 84 C1 ?? ?? ?? 2B CE 0F 84 5E ?? ?? ?? 2B CE 0F 84 BA ?? ?? ?? 2B CE }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_ASUSSAIO_sys_077174a6 {
    meta:
        description = "Auto-generated opcode signature for ASUSSAIO.sys"
        sha256 = "077174a62a1509a614c71bcb3e4127c4594f33260c1e732c915ea33f61d5e8ef"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3D 40 ?? ?? ?? 0F 84 4F ?? ?? ?? 3D 44 ?? ?? ?? 0F 84 36 ?? ?? ?? 3D 68 ?? ?? ?? 0F 84 FD ?? ?? ?? 3D 70 ?? ?? ?? 0F 84 A9 ?? ?? ?? 3D 74 ?? ?? ?? 0F 84 80 ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_1_sys_32ab7ed3 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_1.sys"
        sha256 = "32ab7ed356988fc3b153a414bf7ad6ed3319e8005a6b9685544e525b4da5e526"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_2_sys_116b3e7e {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_2.sys"
        sha256 = "116b3e7e39fcdc99f42e0c72d274596bc07152701092eda069a2d8b81518dcce"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_3_sys_dc31be84 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_3.sys"
        sha256 = "dc31be84f09671aa95c5c15ac0dd2ff5a5bae399b4756e81595c16549f0c9268"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_6_sys_c9eab2a2 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_6.sys"
        sha256 = "c9eab2a2c880d21d80002d6cccb5f05a848fd8367576ded310a71272bf04cb68"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_7_sys_034dc944 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_7.sys"
        sha256 = "034dc94469620ed716ae6db6ff34ee4e3df7dc15d8bd8288b97747435d13aa62"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_sys_315f5675 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a.sys"
        sha256 = "315f56751306b5e9e0bc9361427794dd06acfc624adb02d9b245f6d2bbb9f40d"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_8_sys_bfbbd8d8 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_8.sys"
        sha256 = "bfbbd8d82383d118204e5fab4e2965b1da334ee11c96ec512ac7368ad35fa645"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_1_sys_7cc556e2 {
    meta:
        description = "Auto-generated opcode signature for brcmplus_1.sys"
        sha256 = "7cc556e251dfc3b6328819f44cd23ef8f291159e6d504378810edeca61026195"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 D1 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 B9 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 A0 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 77 81 FA ?? ?? ?? ?? 74 65 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_ATSwpDrv_sys_132fd1b8 {
    meta:
        description = "Auto-generated opcode signature for ATSwpDrv.sys"
        sha256 = "132fd1b8f1a26e02579565f8434047f98e3e78f9850ce782b172a8e8e284bc4e"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 0F 87 97 ?? ?? ?? 81 FD ?? ?? ?? ?? 74 68 8B C5 2D 74 ?? ?? ?? 0F 84 17 ?? ?? ?? 83 E8 ?? 74 0E 83 E8 ?? 74 09 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_3_sys_96939262 {
    meta:
        description = "Auto-generated opcode signature for brcmplus_3.sys"
        sha256 = "9693926263f3c8f0caf262eb9322c95abb45ddb664be5b0fad083821e6d4f261"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 D1 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 B9 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 A0 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 77 81 FA ?? ?? ?? ?? 74 65 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_4_sys_df24d476 {
    meta:
        description = "Auto-generated opcode signature for brcmplus_4.sys"
        sha256 = "df24d4767bd29ab4b5fe955d690ebf92de44d2080d861d7448056139e76fb29f"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_5_sys_6976d926 {
    meta:
        description = "Auto-generated opcode signature for brcmplus_5.sys"
        sha256 = "6976d9267b78702f95fd4506fb3061e83659bc0412772964a55415ec65256853"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_bsitf_1_sys_517201d0 {
    meta:
        description = "Auto-generated opcode signature for bsitf_1.sys"
        sha256 = "517201d0f304c6644d79358f9cb587147bf71991923e15fe856f8dfb6731e58c"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 AD ?? ?? ?? 45 8D ?? ?? 41 2B ?? 0F 84 E0 ?? ?? ?? 41 2B ?? 0F 84 76 ?? ?? ?? 41 2B ?? 0F 84 D1 ?? ?? ?? 41 2B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_bsitf_2_sys_f743bec7 {
    meta:
        description = "Auto-generated opcode signature for bsitf_2.sys"
        sha256 = "f743bec7528848f6ae893eff849be21463dc78d2decfd7bcf50f165d2e03f1dd"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 65 ?? ?? ?? 41 8D ?? ?? 2B CE 0F 84 C3 ?? ?? ?? 2B CE 0F 84 60 ?? ?? ?? 2B CE 0F 84 BC ?? ?? ?? 2B CE }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_sys_feb59a73 {
    meta:
        description = "Auto-generated opcode signature for brcmplus.sys"
        sha256 = "feb59a7398788cb4e720cc7f48a5f85a491464114830faa9e5419d94055b6839"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_bsitf_sys_4f6dbdac {
    meta:
        description = "Auto-generated opcode signature for bsitf.sys"
        sha256 = "4f6dbdacac45fac1d0f3ae68cd5303bb79d3c4f12b5a8ed9e5d3c1fd66a5bd54"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 AD ?? ?? ?? 45 8D ?? ?? 41 2B ?? 0F 84 E0 ?? ?? ?? 41 2B ?? 0F 84 76 ?? ?? ?? 41 2B ?? 0F 84 D1 ?? ?? ?? 41 2B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_CorsairGamingAudio64_sys_a9be099b {
    meta:
        description = "Auto-generated opcode signature for CorsairGamingAudio64.sys"
        sha256 = "a9be099b7a5f590d95bfd4973d873e59d92b7e3560bf4f011f4d4eb8d0c7d92d"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 85 C0 79 15 89 47 ?? 48 83 ?? ?? ?? 33 D2 48 8B ?? FF 15 ?? ?? ?? ?? EB 42 48 85 ?? 74 14 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_DDDriver64Dcsa_1_sys_3077a0ea {
    meta:
        description = "Auto-generated opcode signature for DDDriver64Dcsa_1.sys"
        sha256 = "3077a0ea649d914cce40e2f84d31387b1790fd343264d8f8ac2e4802d1ba8633"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B CA 0F 87 45 ?? ?? ?? 0F 84 0E ?? ?? ?? 41 B8 ?? ?? ?? ?? 41 3B ?? 0F 84 CB ?? ?? ?? 41 B8 ?? ?? ?? ?? 41 3B ?? 0F 84 81 ?? ?? ?? 81 F9 ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_elxplus_1_sys_08641b71 {
    meta:
        description = "Auto-generated opcode signature for elxplus_1.sys"
        sha256 = "08641b71a84741c4c8ca2608dd24c5f8caa1f76d08317cd345a3ee9bbb766161"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 D1 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 B9 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 A0 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 77 81 FA ?? ?? ?? ?? 74 65 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_elxplus_3_sys_902f4c05 {
    meta:
        description = "Auto-generated opcode signature for elxplus_3.sys"
        sha256 = "902f4c05d6feb669e7f8f91b1e9904b1470df334aaf37ff45a86e6505b053c7a"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 D1 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 B9 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 A0 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 77 81 FA ?? ?? ?? ?? 74 65 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_elxplus_4_sys_4f6b7abb {
    meta:
        description = "Auto-generated opcode signature for elxplus_4.sys"
        sha256 = "4f6b7abbea49e752483603f9d63be9f32f3696301353ce210d11669088ffee03"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_elxplus_5_sys_52fc9efb {
    meta:
        description = "Auto-generated opcode signature for elxplus_5.sys"
        sha256 = "52fc9efb43c8e8535cff83a564fb958b4ac47a253c97bde81b6ea01cee3a6263"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_eWinIo64_1_sys_7f41bc42 {
    meta:
        description = "Auto-generated opcode signature for eWinIo64_1.sys"
        sha256 = "7f41bc42a672bd3c97a3d99e58e9eef050cafedb6362b4afdf0dbcbbc50f1f4e"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 9B ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 08 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 8C ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 18 48 8D ?? ?? ?? ?? ?? E8 ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_eWinIo64_sys_935a5e6f {
    meta:
        description = "Auto-generated opcode signature for eWinIo64.sys"
        sha256 = "935a5e6f452302c0ef1732d75f6d73e9eae8806ade83aec8f0d14b8e36902df3"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 9B ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 08 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 8C ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 18 48 8D ?? ?? ?? ?? ?? E8 ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_fbiosdrv_4_sys_327e2901 {
    meta:
        description = "Auto-generated opcode signature for fbiosdrv_4.sys"
        sha256 = "327e290141625c3e810d741ca106651c5a8eef5dfa6477acc5843d9d80dfc6fa"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 77 59 81 7C ?? ?? ?? ?? ?? ?? 0F 84 0E ?? ?? ?? 81 7C ?? ?? ?? ?? ?? ?? 0F 84 88 ?? ?? ?? 81 7C ?? ?? ?? ?? ?? ?? 0F 84 92 ?? ?? ?? 81 7C ?? ?? ?? ?? ?? ?? 0F 84 9C ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_fbiosdrv_6_sys_2b897fb7 {
    meta:
        description = "Auto-generated opcode signature for fbiosdrv_6.sys"
        sha256 = "2b897fb7344dab8e6cf50e9a29d11ae4452cb81410688c15fccb61350740ff5a"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 74 4A 41 83 ?? ?? 74 3D 41 83 ?? ?? 74 30 41 83 ?? ?? 74 23 41 83 ?? ?? 74 16 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_fpwinio_2_sys_ed0a23bf {
    meta:
        description = "Auto-generated opcode signature for fpwinio_2.sys"
        sha256 = "ed0a23bf76dca9e7fef2cacde30b3cecc95ab72538a76a6181d7ee692d18f195"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 2D ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 B2 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 C9 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 A7 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 19 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_FPWinIo_3_sys_85be339b {
    meta:
        description = "Auto-generated opcode signature for FPWinIo_3.sys"
        sha256 = "85be339b920309eb81c785ffac7903b69959674bad3002e5b9ad941c1b5b00ef"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 58 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 DD ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 F4 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 D2 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 44 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_fpwinio_5_sys_1635672b {
    meta:
        description = "Auto-generated opcode signature for fpwinio_5.sys"
        sha256 = "1635672b229d0a6256557fe89d8bea67c45bfca80846c596022df02a6a7a5f0c"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 2D ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 B2 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 C9 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 A7 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 19 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_LBAI_6_sys_b37c14b8 {
    meta:
        description = "Auto-generated opcode signature for LBAI_6.sys"
        sha256 = "b37c14b8a6642380ba105336888c111207b223af6db68c16de833b1f65c4d4d1"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 2D 00 ?? ?? ?? 74 2B 83 E8 ?? 74 19 83 F8 ?? 74 07 BF 02 ?? ?? ?? EB 27 48 8B ?? 48 8B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_LBAI_8_sys_c42ca207 {
    meta:
        description = "Auto-generated opcode signature for LBAI_8.sys"
        sha256 = "c42ca2076a4b83b675be3fcd5d95f9428073a3f6f5204cba34a6d3e23c198b00"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 2D 00 ?? ?? ?? 74 2B 83 E8 ?? 74 19 83 F8 ?? 74 07 BF 02 ?? ?? ?? EB 27 48 8B ?? 48 8B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_LBAI_sys_8a25a75f {
    meta:
        description = "Auto-generated opcode signature for LBAI.sys"
        sha256 = "8a25a75f82717ae59df41096a4c942bb96dbeeb2f8e02b47a7e68398409d84eb"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 2D 00 ?? ?? ?? 74 2B 83 E8 ?? 74 19 83 F8 ?? 74 07 BF 02 ?? ?? ?? EB 27 48 8B ?? 48 8B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_log1000_sys_8e1e03aa {
    meta:
        description = "Auto-generated opcode signature for log1000.sys"
        sha256 = "8e1e03aabb7d91ced4310eb5bb3101fe45a4d6f4bd03cdc7c6e6b4e9a03192f1"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 3B ?? 77 14 74 45 41 2B ?? 74 40 2B C2 74 3C 83 E8 ?? 74 37 2B C2 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_PBADRV64_sys_f6cb6c4b {
    meta:
        description = "Auto-generated opcode signature for PBADRV64.sys"
        sha256 = "f6cb6c4b5b206e75bc8eb125363b1a095ba24fcc997a10605d59fce44ba8651c"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 3B ?? 0F 87 88 ?? ?? ?? 0F 84 60 ?? ?? ?? 41 B9 ?? ?? ?? ?? 41 3B ?? 0F 87 9C ?? ?? ?? 0F 84 7C ?? ?? ?? 2D 00 ?? ?? ?? 0F 84 57 ?? ?? ?? 83 E8 ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_PCIe_FBR01_sys_c026b01d {
    meta:
        description = "Auto-generated opcode signature for PCIe-FBR01.sys"
        sha256 = "c026b01d384042308cc61290efc82da0704587eba5735e128037bf4f497c4118"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 EA ?? ?? ?? ?? 0F 84 CE ?? ?? ?? 81 EA ?? ?? ?? ?? 0F 84 81 ?? ?? ?? 81 EA ?? ?? ?? ?? 74 7E 81 EA ?? ?? ?? ?? 74 4E 83 EA ?? 74 29 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_Plx6000_NT_sys_2b302764 {
    meta:
        description = "Auto-generated opcode signature for Plx6000_NT.sys"
        sha256 = "2b302764c7317fd08ebdd05e14aa1b6679863e192b6b133a1f5b550b1659b89b"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 83 3D ?? ?? ?? ?? ?? 74 37 8B 84 ?? ?? ?? ?? ?? 89 44 ?? ?? 44 0F ?? ?? ?? ?? 48 8B ?? ?? ?? 44 0F ?? ?? ?? 48 8B ?? ?? ?? 0F B6 50 ?? 48 8B ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_Plx8000_NT_sys_24079671 {
    meta:
        description = "Auto-generated opcode signature for Plx8000_NT.sys"
        sha256 = "24079671dba8bda0ef405ffe33beadf7ef77e9b6fa6697b5445f4c715443ca5b"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 77 48 81 7C ?? ?? ?? ?? ?? ?? 0F 84 33 ?? ?? ?? 8B 44 ?? ?? 2D 00 ?? ?? ?? 89 44 ?? ?? 81 7C ?? ?? ?? ?? ?? ?? 0F 87 E1 ?? ?? ?? 8B 44 ?? ?? 48 8D ?? ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_PlxSvc_2_sys_14b9e640 {
    meta:
        description = "Auto-generated opcode signature for PlxSvc_2.sys"
        sha256 = "14b9e640fa7f09d5b3bed7852defccb1ac1f89f49971db4d4b4599acbbedfeb9"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C8 77 18 74 61 8B C1 41 2B ?? 74 5A 83 E8 ?? 74 55 83 E8 ?? 74 50 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_WinIo64_sys_c4a65722 {
    meta:
        description = "Auto-generated opcode signature for WinIo64.sys"
        sha256 = "c4a657226ccf745b8f1c113888de8063157db157acfd58c86192d15a59a35ecd"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 75 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 E2 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 55 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 C1 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 70 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_QIOMem_sys_6fc84fed {
    meta:
        description = "Auto-generated opcode signature for QIOMem.sys"
        sha256 = "6fc84fed46336559a6c5e7731d1abc81059893c4a1042e07c04d389e46617338"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 2D 30 ?? ?? ?? 74 05 83 E8 ?? 75 3B 8D 87 ?? ?? ?? ?? 50 6A 01 53 FF 15 ?? ?? ?? ?? 85 C0 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_rtbth_sys_bc2c37da {
    meta:
        description = "Auto-generated opcode signature for rtbth.sys"
        sha256 = "bc2c37da8ee837aaad790bc002a63c93a82470302133dcc4b6ba07e477f09346"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 44 3B ?? 77 71 74 6A 41 8B ?? 2D 02 ?? ?? ?? 74 50 2D FE ?? ?? ?? 74 2B 83 E8 ?? 74 26 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_AsusBSItf_1_sys_b80285de {
    meta:
        description = "Auto-generated opcode signature for AsusBSItf_1.sys"
        sha256 = "b80285de358e5371919438ca3f194ac6f6a921bef40d11579b2e6231ce2b6517"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 68 ?? ?? ?? 41 8D ?? ?? 2B CE 0F 84 C1 ?? ?? ?? 2B CE 0F 84 5E ?? ?? ?? 2B CE 0F 84 BA ?? ?? ?? 2B CE }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_AsusBSItf_sys_44fa1d27 {
    meta:
        description = "Auto-generated opcode signature for AsusBSItf.sys"
        sha256 = "44fa1d275e58ce0b25b88164f1e7286b24ad46a5df49afa009100cf2c4279d33"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 68 ?? ?? ?? 41 8D ?? ?? 2B CE 0F 84 C1 ?? ?? ?? 2B CE 0F 84 5E ?? ?? ?? 2B CE 0F 84 BA ?? ?? ?? 2B CE }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_ASUSSAIO_sys_077174a6 {
    meta:
        description = "Auto-generated opcode signature for ASUSSAIO.sys"
        sha256 = "077174a62a1509a614c71bcb3e4127c4594f33260c1e732c915ea33f61d5e8ef"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3D 40 ?? ?? ?? 0F 84 4F ?? ?? ?? 3D 44 ?? ?? ?? 0F 84 36 ?? ?? ?? 3D 68 ?? ?? ?? 0F 84 FD ?? ?? ?? 3D 70 ?? ?? ?? 0F 84 A9 ?? ?? ?? 3D 74 ?? ?? ?? 0F 84 80 ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_1_sys_32ab7ed3 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_1.sys"
        sha256 = "32ab7ed356988fc3b153a414bf7ad6ed3319e8005a6b9685544e525b4da5e526"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_2_sys_116b3e7e {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_2.sys"
        sha256 = "116b3e7e39fcdc99f42e0c72d274596bc07152701092eda069a2d8b81518dcce"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_3_sys_dc31be84 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_3.sys"
        sha256 = "dc31be84f09671aa95c5c15ac0dd2ff5a5bae399b4756e81595c16549f0c9268"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_6_sys_c9eab2a2 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_6.sys"
        sha256 = "c9eab2a2c880d21d80002d6cccb5f05a848fd8367576ded310a71272bf04cb68"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_7_sys_034dc944 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_7.sys"
        sha256 = "034dc94469620ed716ae6db6ff34ee4e3df7dc15d8bd8288b97747435d13aa62"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_sys_315f5675 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a.sys"
        sha256 = "315f56751306b5e9e0bc9361427794dd06acfc624adb02d9b245f6d2bbb9f40d"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_8_sys_bfbbd8d8 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_8.sys"
        sha256 = "bfbbd8d82383d118204e5fab4e2965b1da334ee11c96ec512ac7368ad35fa645"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_1_sys_7cc556e2 {
    meta:
        description = "Auto-generated opcode signature for brcmplus_1.sys"
        sha256 = "7cc556e251dfc3b6328819f44cd23ef8f291159e6d504378810edeca61026195"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 D1 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 B9 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 A0 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 77 81 FA ?? ?? ?? ?? 74 65 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_ATSwpDrv_sys_132fd1b8 {
    meta:
        description = "Auto-generated opcode signature for ATSwpDrv.sys"
        sha256 = "132fd1b8f1a26e02579565f8434047f98e3e78f9850ce782b172a8e8e284bc4e"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 0F 87 97 ?? ?? ?? 81 FD ?? ?? ?? ?? 74 68 8B C5 2D 74 ?? ?? ?? 0F 84 17 ?? ?? ?? 83 E8 ?? 74 0E 83 E8 ?? 74 09 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_3_sys_96939262 {
    meta:
        description = "Auto-generated opcode signature for brcmplus_3.sys"
        sha256 = "9693926263f3c8f0caf262eb9322c95abb45ddb664be5b0fad083821e6d4f261"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 D1 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 B9 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 A0 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 77 81 FA ?? ?? ?? ?? 74 65 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_4_sys_df24d476 {
    meta:
        description = "Auto-generated opcode signature for brcmplus_4.sys"
        sha256 = "df24d4767bd29ab4b5fe955d690ebf92de44d2080d861d7448056139e76fb29f"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_5_sys_6976d926 {
    meta:
        description = "Auto-generated opcode signature for brcmplus_5.sys"
        sha256 = "6976d9267b78702f95fd4506fb3061e83659bc0412772964a55415ec65256853"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_bsitf_1_sys_517201d0 {
    meta:
        description = "Auto-generated opcode signature for bsitf_1.sys"
        sha256 = "517201d0f304c6644d79358f9cb587147bf71991923e15fe856f8dfb6731e58c"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 AD ?? ?? ?? 45 8D ?? ?? 41 2B ?? 0F 84 E0 ?? ?? ?? 41 2B ?? 0F 84 76 ?? ?? ?? 41 2B ?? 0F 84 D1 ?? ?? ?? 41 2B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_bsitf_2_sys_f743bec7 {
    meta:
        description = "Auto-generated opcode signature for bsitf_2.sys"
        sha256 = "f743bec7528848f6ae893eff849be21463dc78d2decfd7bcf50f165d2e03f1dd"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 65 ?? ?? ?? 41 8D ?? ?? 2B CE 0F 84 C3 ?? ?? ?? 2B CE 0F 84 60 ?? ?? ?? 2B CE 0F 84 BC ?? ?? ?? 2B CE }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_sys_feb59a73 {
    meta:
        description = "Auto-generated opcode signature for brcmplus.sys"
        sha256 = "feb59a7398788cb4e720cc7f48a5f85a491464114830faa9e5419d94055b6839"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_bsitf_sys_4f6dbdac {
    meta:
        description = "Auto-generated opcode signature for bsitf.sys"
        sha256 = "4f6dbdacac45fac1d0f3ae68cd5303bb79d3c4f12b5a8ed9e5d3c1fd66a5bd54"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 AD ?? ?? ?? 45 8D ?? ?? 41 2B ?? 0F 84 E0 ?? ?? ?? 41 2B ?? 0F 84 76 ?? ?? ?? 41 2B ?? 0F 84 D1 ?? ?? ?? 41 2B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_CorsairGamingAudio64_sys_a9be099b {
    meta:
        description = "Auto-generated opcode signature for CorsairGamingAudio64.sys"
        sha256 = "a9be099b7a5f590d95bfd4973d873e59d92b7e3560bf4f011f4d4eb8d0c7d92d"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 85 C0 79 15 89 47 ?? 48 83 ?? ?? ?? 33 D2 48 8B ?? FF 15 ?? ?? ?? ?? EB 42 48 85 ?? 74 14 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_DDDriver64Dcsa_1_sys_3077a0ea {
    meta:
        description = "Auto-generated opcode signature for DDDriver64Dcsa_1.sys"
        sha256 = "3077a0ea649d914cce40e2f84d31387b1790fd343264d8f8ac2e4802d1ba8633"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B CA 0F 87 45 ?? ?? ?? 0F 84 0E ?? ?? ?? 41 B8 ?? ?? ?? ?? 41 3B ?? 0F 84 CB ?? ?? ?? 41 B8 ?? ?? ?? ?? 41 3B ?? 0F 84 81 ?? ?? ?? 81 F9 ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_elxplus_1_sys_08641b71 {
    meta:
        description = "Auto-generated opcode signature for elxplus_1.sys"
        sha256 = "08641b71a84741c4c8ca2608dd24c5f8caa1f76d08317cd345a3ee9bbb766161"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 D1 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 B9 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 A0 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 77 81 FA ?? ?? ?? ?? 74 65 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_elxplus_3_sys_902f4c05 {
    meta:
        description = "Auto-generated opcode signature for elxplus_3.sys"
        sha256 = "902f4c05d6feb669e7f8f91b1e9904b1470df334aaf37ff45a86e6505b053c7a"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 D1 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 B9 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 A0 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 77 81 FA ?? ?? ?? ?? 74 65 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_elxplus_4_sys_4f6b7abb {
    meta:
        description = "Auto-generated opcode signature for elxplus_4.sys"
        sha256 = "4f6b7abbea49e752483603f9d63be9f32f3696301353ce210d11669088ffee03"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_elxplus_5_sys_52fc9efb {
    meta:
        description = "Auto-generated opcode signature for elxplus_5.sys"
        sha256 = "52fc9efb43c8e8535cff83a564fb958b4ac47a253c97bde81b6ea01cee3a6263"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_eWinIo64_1_sys_7f41bc42 {
    meta:
        description = "Auto-generated opcode signature for eWinIo64_1.sys"
        sha256 = "7f41bc42a672bd3c97a3d99e58e9eef050cafedb6362b4afdf0dbcbbc50f1f4e"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 9B ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 08 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 8C ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 18 48 8D ?? ?? ?? ?? ?? E8 ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_eWinIo64_sys_935a5e6f {
    meta:
        description = "Auto-generated opcode signature for eWinIo64.sys"
        sha256 = "935a5e6f452302c0ef1732d75f6d73e9eae8806ade83aec8f0d14b8e36902df3"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 9B ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 08 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 8C ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 18 48 8D ?? ?? ?? ?? ?? E8 ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_fbiosdrv_4_sys_327e2901 {
    meta:
        description = "Auto-generated opcode signature for fbiosdrv_4.sys"
        sha256 = "327e290141625c3e810d741ca106651c5a8eef5dfa6477acc5843d9d80dfc6fa"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 77 59 81 7C ?? ?? ?? ?? ?? ?? 0F 84 0E ?? ?? ?? 81 7C ?? ?? ?? ?? ?? ?? 0F 84 88 ?? ?? ?? 81 7C ?? ?? ?? ?? ?? ?? 0F 84 92 ?? ?? ?? 81 7C ?? ?? ?? ?? ?? ?? 0F 84 9C ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_fbiosdrv_6_sys_2b897fb7 {
    meta:
        description = "Auto-generated opcode signature for fbiosdrv_6.sys"
        sha256 = "2b897fb7344dab8e6cf50e9a29d11ae4452cb81410688c15fccb61350740ff5a"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 74 4A 41 83 ?? ?? 74 3D 41 83 ?? ?? 74 30 41 83 ?? ?? 74 23 41 83 ?? ?? 74 16 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_fpwinio_2_sys_ed0a23bf {
    meta:
        description = "Auto-generated opcode signature for fpwinio_2.sys"
        sha256 = "ed0a23bf76dca9e7fef2cacde30b3cecc95ab72538a76a6181d7ee692d18f195"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 2D ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 B2 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 C9 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 A7 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 19 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_FPWinIo_3_sys_85be339b {
    meta:
        description = "Auto-generated opcode signature for FPWinIo_3.sys"
        sha256 = "85be339b920309eb81c785ffac7903b69959674bad3002e5b9ad941c1b5b00ef"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 58 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 DD ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 F4 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 D2 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 44 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_fpwinio_5_sys_1635672b {
    meta:
        description = "Auto-generated opcode signature for fpwinio_5.sys"
        sha256 = "1635672b229d0a6256557fe89d8bea67c45bfca80846c596022df02a6a7a5f0c"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 2D ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 B2 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 C9 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 A7 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 19 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_LBAI_6_sys_b37c14b8 {
    meta:
        description = "Auto-generated opcode signature for LBAI_6.sys"
        sha256 = "b37c14b8a6642380ba105336888c111207b223af6db68c16de833b1f65c4d4d1"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 2D 00 ?? ?? ?? 74 2B 83 E8 ?? 74 19 83 F8 ?? 74 07 BF 02 ?? ?? ?? EB 27 48 8B ?? 48 8B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_LBAI_8_sys_c42ca207 {
    meta:
        description = "Auto-generated opcode signature for LBAI_8.sys"
        sha256 = "c42ca2076a4b83b675be3fcd5d95f9428073a3f6f5204cba34a6d3e23c198b00"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 2D 00 ?? ?? ?? 74 2B 83 E8 ?? 74 19 83 F8 ?? 74 07 BF 02 ?? ?? ?? EB 27 48 8B ?? 48 8B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_LBAI_sys_8a25a75f {
    meta:
        description = "Auto-generated opcode signature for LBAI.sys"
        sha256 = "8a25a75f82717ae59df41096a4c942bb96dbeeb2f8e02b47a7e68398409d84eb"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 2D 00 ?? ?? ?? 74 2B 83 E8 ?? 74 19 83 F8 ?? 74 07 BF 02 ?? ?? ?? EB 27 48 8B ?? 48 8B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_log1000_sys_8e1e03aa {
    meta:
        description = "Auto-generated opcode signature for log1000.sys"
        sha256 = "8e1e03aabb7d91ced4310eb5bb3101fe45a4d6f4bd03cdc7c6e6b4e9a03192f1"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 3B ?? 77 14 74 45 41 2B ?? 74 40 2B C2 74 3C 83 E8 ?? 74 37 2B C2 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_PBADRV64_sys_f6cb6c4b {
    meta:
        description = "Auto-generated opcode signature for PBADRV64.sys"
        sha256 = "f6cb6c4b5b206e75bc8eb125363b1a095ba24fcc997a10605d59fce44ba8651c"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 3B ?? 0F 87 88 ?? ?? ?? 0F 84 60 ?? ?? ?? 41 B9 ?? ?? ?? ?? 41 3B ?? 0F 87 9C ?? ?? ?? 0F 84 7C ?? ?? ?? 2D 00 ?? ?? ?? 0F 84 57 ?? ?? ?? 83 E8 ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_PCIe_FBR01_sys_c026b01d {
    meta:
        description = "Auto-generated opcode signature for PCIe-FBR01.sys"
        sha256 = "c026b01d384042308cc61290efc82da0704587eba5735e128037bf4f497c4118"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 EA ?? ?? ?? ?? 0F 84 CE ?? ?? ?? 81 EA ?? ?? ?? ?? 0F 84 81 ?? ?? ?? 81 EA ?? ?? ?? ?? 74 7E 81 EA ?? ?? ?? ?? 74 4E 83 EA ?? 74 29 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_Plx6000_NT_sys_2b302764 {
    meta:
        description = "Auto-generated opcode signature for Plx6000_NT.sys"
        sha256 = "2b302764c7317fd08ebdd05e14aa1b6679863e192b6b133a1f5b550b1659b89b"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 83 3D ?? ?? ?? ?? ?? 74 37 8B 84 ?? ?? ?? ?? ?? 89 44 ?? ?? 44 0F ?? ?? ?? ?? 48 8B ?? ?? ?? 44 0F ?? ?? ?? 48 8B ?? ?? ?? 0F B6 50 ?? 48 8B ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_Plx8000_NT_sys_24079671 {
    meta:
        description = "Auto-generated opcode signature for Plx8000_NT.sys"
        sha256 = "24079671dba8bda0ef405ffe33beadf7ef77e9b6fa6697b5445f4c715443ca5b"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 77 48 81 7C ?? ?? ?? ?? ?? ?? 0F 84 33 ?? ?? ?? 8B 44 ?? ?? 2D 00 ?? ?? ?? 89 44 ?? ?? 81 7C ?? ?? ?? ?? ?? ?? 0F 87 E1 ?? ?? ?? 8B 44 ?? ?? 48 8D ?? ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_PlxSvc_2_sys_14b9e640 {
    meta:
        description = "Auto-generated opcode signature for PlxSvc_2.sys"
        sha256 = "14b9e640fa7f09d5b3bed7852defccb1ac1f89f49971db4d4b4599acbbedfeb9"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C8 77 18 74 61 8B C1 41 2B ?? 74 5A 83 E8 ?? 74 55 83 E8 ?? 74 50 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_WinIo64_sys_c4a65722 {
    meta:
        description = "Auto-generated opcode signature for WinIo64.sys"
        sha256 = "c4a657226ccf745b8f1c113888de8063157db157acfd58c86192d15a59a35ecd"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 75 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 E2 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 55 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 C1 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 70 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_QIOMem_sys_6fc84fed {
    meta:
        description = "Auto-generated opcode signature for QIOMem.sys"
        sha256 = "6fc84fed46336559a6c5e7731d1abc81059893c4a1042e07c04d389e46617338"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 2D 30 ?? ?? ?? 74 05 83 E8 ?? 75 3B 8D 87 ?? ?? ?? ?? 50 6A 01 53 FF 15 ?? ?? ?? ?? 85 C0 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_rtbth_sys_bc2c37da {
    meta:
        description = "Auto-generated opcode signature for rtbth.sys"
        sha256 = "bc2c37da8ee837aaad790bc002a63c93a82470302133dcc4b6ba07e477f09346"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 44 3B ?? 77 71 74 6A 41 8B ?? 2D 02 ?? ?? ?? 74 50 2D FE ?? ?? ?? 74 2B 83 E8 ?? 74 26 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_AsusBSItf_1_sys_b80285de {
    meta:
        description = "Auto-generated opcode signature for AsusBSItf_1.sys"
        sha256 = "b80285de358e5371919438ca3f194ac6f6a921bef40d11579b2e6231ce2b6517"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 68 ?? ?? ?? 41 8D ?? ?? 2B CE 0F 84 C1 ?? ?? ?? 2B CE 0F 84 5E ?? ?? ?? 2B CE 0F 84 BA ?? ?? ?? 2B CE }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_AsusBSItf_sys_44fa1d27 {
    meta:
        description = "Auto-generated opcode signature for AsusBSItf.sys"
        sha256 = "44fa1d275e58ce0b25b88164f1e7286b24ad46a5df49afa009100cf2c4279d33"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 68 ?? ?? ?? 41 8D ?? ?? 2B CE 0F 84 C1 ?? ?? ?? 2B CE 0F 84 5E ?? ?? ?? 2B CE 0F 84 BA ?? ?? ?? 2B CE }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_ASUSSAIO_sys_077174a6 {
    meta:
        description = "Auto-generated opcode signature for ASUSSAIO.sys"
        sha256 = "077174a62a1509a614c71bcb3e4127c4594f33260c1e732c915ea33f61d5e8ef"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3D 40 ?? ?? ?? 0F 84 4F ?? ?? ?? 3D 44 ?? ?? ?? 0F 84 36 ?? ?? ?? 3D 68 ?? ?? ?? 0F 84 FD ?? ?? ?? 3D 70 ?? ?? ?? 0F 84 A9 ?? ?? ?? 3D 74 ?? ?? ?? 0F 84 80 ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_1_sys_32ab7ed3 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_1.sys"
        sha256 = "32ab7ed356988fc3b153a414bf7ad6ed3319e8005a6b9685544e525b4da5e526"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_2_sys_116b3e7e {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_2.sys"
        sha256 = "116b3e7e39fcdc99f42e0c72d274596bc07152701092eda069a2d8b81518dcce"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_3_sys_dc31be84 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_3.sys"
        sha256 = "dc31be84f09671aa95c5c15ac0dd2ff5a5bae399b4756e81595c16549f0c9268"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_6_sys_c9eab2a2 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_6.sys"
        sha256 = "c9eab2a2c880d21d80002d6cccb5f05a848fd8367576ded310a71272bf04cb68"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_7_sys_034dc944 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_7.sys"
        sha256 = "034dc94469620ed716ae6db6ff34ee4e3df7dc15d8bd8288b97747435d13aa62"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_sys_315f5675 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a.sys"
        sha256 = "315f56751306b5e9e0bc9361427794dd06acfc624adb02d9b245f6d2bbb9f40d"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_8_sys_bfbbd8d8 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_8.sys"
        sha256 = "bfbbd8d82383d118204e5fab4e2965b1da334ee11c96ec512ac7368ad35fa645"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_1_sys_7cc556e2 {
    meta:
        description = "Auto-generated opcode signature for brcmplus_1.sys"
        sha256 = "7cc556e251dfc3b6328819f44cd23ef8f291159e6d504378810edeca61026195"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 D1 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 B9 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 A0 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 77 81 FA ?? ?? ?? ?? 74 65 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_ATSwpDrv_sys_132fd1b8 {
    meta:
        description = "Auto-generated opcode signature for ATSwpDrv.sys"
        sha256 = "132fd1b8f1a26e02579565f8434047f98e3e78f9850ce782b172a8e8e284bc4e"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 0F 87 97 ?? ?? ?? 81 FD ?? ?? ?? ?? 74 68 8B C5 2D 74 ?? ?? ?? 0F 84 17 ?? ?? ?? 83 E8 ?? 74 0E 83 E8 ?? 74 09 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_3_sys_96939262 {
    meta:
        description = "Auto-generated opcode signature for brcmplus_3.sys"
        sha256 = "9693926263f3c8f0caf262eb9322c95abb45ddb664be5b0fad083821e6d4f261"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 D1 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 B9 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 A0 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 77 81 FA ?? ?? ?? ?? 74 65 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_4_sys_df24d476 {
    meta:
        description = "Auto-generated opcode signature for brcmplus_4.sys"
        sha256 = "df24d4767bd29ab4b5fe955d690ebf92de44d2080d861d7448056139e76fb29f"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_5_sys_6976d926 {
    meta:
        description = "Auto-generated opcode signature for brcmplus_5.sys"
        sha256 = "6976d9267b78702f95fd4506fb3061e83659bc0412772964a55415ec65256853"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_bsitf_1_sys_517201d0 {
    meta:
        description = "Auto-generated opcode signature for bsitf_1.sys"
        sha256 = "517201d0f304c6644d79358f9cb587147bf71991923e15fe856f8dfb6731e58c"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 AD ?? ?? ?? 45 8D ?? ?? 41 2B ?? 0F 84 E0 ?? ?? ?? 41 2B ?? 0F 84 76 ?? ?? ?? 41 2B ?? 0F 84 D1 ?? ?? ?? 41 2B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_bsitf_2_sys_f743bec7 {
    meta:
        description = "Auto-generated opcode signature for bsitf_2.sys"
        sha256 = "f743bec7528848f6ae893eff849be21463dc78d2decfd7bcf50f165d2e03f1dd"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 65 ?? ?? ?? 41 8D ?? ?? 2B CE 0F 84 C3 ?? ?? ?? 2B CE 0F 84 60 ?? ?? ?? 2B CE 0F 84 BC ?? ?? ?? 2B CE }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_sys_feb59a73 {
    meta:
        description = "Auto-generated opcode signature for brcmplus.sys"
        sha256 = "feb59a7398788cb4e720cc7f48a5f85a491464114830faa9e5419d94055b6839"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_bsitf_sys_4f6dbdac {
    meta:
        description = "Auto-generated opcode signature for bsitf.sys"
        sha256 = "4f6dbdacac45fac1d0f3ae68cd5303bb79d3c4f12b5a8ed9e5d3c1fd66a5bd54"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 AD ?? ?? ?? 45 8D ?? ?? 41 2B ?? 0F 84 E0 ?? ?? ?? 41 2B ?? 0F 84 76 ?? ?? ?? 41 2B ?? 0F 84 D1 ?? ?? ?? 41 2B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_CorsairGamingAudio64_sys_a9be099b {
    meta:
        description = "Auto-generated opcode signature for CorsairGamingAudio64.sys"
        sha256 = "a9be099b7a5f590d95bfd4973d873e59d92b7e3560bf4f011f4d4eb8d0c7d92d"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 85 C0 79 15 89 47 ?? 48 83 ?? ?? ?? 33 D2 48 8B ?? FF 15 ?? ?? ?? ?? EB 42 48 85 ?? 74 14 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_DDDriver64Dcsa_1_sys_3077a0ea {
    meta:
        description = "Auto-generated opcode signature for DDDriver64Dcsa_1.sys"
        sha256 = "3077a0ea649d914cce40e2f84d31387b1790fd343264d8f8ac2e4802d1ba8633"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B CA 0F 87 45 ?? ?? ?? 0F 84 0E ?? ?? ?? 41 B8 ?? ?? ?? ?? 41 3B ?? 0F 84 CB ?? ?? ?? 41 B8 ?? ?? ?? ?? 41 3B ?? 0F 84 81 ?? ?? ?? 81 F9 ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_elxplus_1_sys_08641b71 {
    meta:
        description = "Auto-generated opcode signature for elxplus_1.sys"
        sha256 = "08641b71a84741c4c8ca2608dd24c5f8caa1f76d08317cd345a3ee9bbb766161"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 D1 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 B9 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 A0 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 77 81 FA ?? ?? ?? ?? 74 65 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_elxplus_3_sys_902f4c05 {
    meta:
        description = "Auto-generated opcode signature for elxplus_3.sys"
        sha256 = "902f4c05d6feb669e7f8f91b1e9904b1470df334aaf37ff45a86e6505b053c7a"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 D1 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 B9 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 A0 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 77 81 FA ?? ?? ?? ?? 74 65 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_elxplus_4_sys_4f6b7abb {
    meta:
        description = "Auto-generated opcode signature for elxplus_4.sys"
        sha256 = "4f6b7abbea49e752483603f9d63be9f32f3696301353ce210d11669088ffee03"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_elxplus_5_sys_52fc9efb {
    meta:
        description = "Auto-generated opcode signature for elxplus_5.sys"
        sha256 = "52fc9efb43c8e8535cff83a564fb958b4ac47a253c97bde81b6ea01cee3a6263"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_eWinIo64_1_sys_7f41bc42 {
    meta:
        description = "Auto-generated opcode signature for eWinIo64_1.sys"
        sha256 = "7f41bc42a672bd3c97a3d99e58e9eef050cafedb6362b4afdf0dbcbbc50f1f4e"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 9B ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 08 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 8C ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 18 48 8D ?? ?? ?? ?? ?? E8 ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_eWinIo64_sys_935a5e6f {
    meta:
        description = "Auto-generated opcode signature for eWinIo64.sys"
        sha256 = "935a5e6f452302c0ef1732d75f6d73e9eae8806ade83aec8f0d14b8e36902df3"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 9B ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 08 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 8C ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 18 48 8D ?? ?? ?? ?? ?? E8 ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_fbiosdrv_4_sys_327e2901 {
    meta:
        description = "Auto-generated opcode signature for fbiosdrv_4.sys"
        sha256 = "327e290141625c3e810d741ca106651c5a8eef5dfa6477acc5843d9d80dfc6fa"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 77 59 81 7C ?? ?? ?? ?? ?? ?? 0F 84 0E ?? ?? ?? 81 7C ?? ?? ?? ?? ?? ?? 0F 84 88 ?? ?? ?? 81 7C ?? ?? ?? ?? ?? ?? 0F 84 92 ?? ?? ?? 81 7C ?? ?? ?? ?? ?? ?? 0F 84 9C ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_fbiosdrv_6_sys_2b897fb7 {
    meta:
        description = "Auto-generated opcode signature for fbiosdrv_6.sys"
        sha256 = "2b897fb7344dab8e6cf50e9a29d11ae4452cb81410688c15fccb61350740ff5a"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 74 4A 41 83 ?? ?? 74 3D 41 83 ?? ?? 74 30 41 83 ?? ?? 74 23 41 83 ?? ?? 74 16 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_fpwinio_2_sys_ed0a23bf {
    meta:
        description = "Auto-generated opcode signature for fpwinio_2.sys"
        sha256 = "ed0a23bf76dca9e7fef2cacde30b3cecc95ab72538a76a6181d7ee692d18f195"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 2D ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 B2 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 C9 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 A7 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 19 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_FPWinIo_3_sys_85be339b {
    meta:
        description = "Auto-generated opcode signature for FPWinIo_3.sys"
        sha256 = "85be339b920309eb81c785ffac7903b69959674bad3002e5b9ad941c1b5b00ef"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 58 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 DD ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 F4 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 D2 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 44 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_fpwinio_5_sys_1635672b {
    meta:
        description = "Auto-generated opcode signature for fpwinio_5.sys"
        sha256 = "1635672b229d0a6256557fe89d8bea67c45bfca80846c596022df02a6a7a5f0c"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 2D ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 B2 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 C9 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 A7 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 19 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_LBAI_6_sys_b37c14b8 {
    meta:
        description = "Auto-generated opcode signature for LBAI_6.sys"
        sha256 = "b37c14b8a6642380ba105336888c111207b223af6db68c16de833b1f65c4d4d1"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 2D 00 ?? ?? ?? 74 2B 83 E8 ?? 74 19 83 F8 ?? 74 07 BF 02 ?? ?? ?? EB 27 48 8B ?? 48 8B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_LBAI_8_sys_c42ca207 {
    meta:
        description = "Auto-generated opcode signature for LBAI_8.sys"
        sha256 = "c42ca2076a4b83b675be3fcd5d95f9428073a3f6f5204cba34a6d3e23c198b00"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 2D 00 ?? ?? ?? 74 2B 83 E8 ?? 74 19 83 F8 ?? 74 07 BF 02 ?? ?? ?? EB 27 48 8B ?? 48 8B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_LBAI_sys_8a25a75f {
    meta:
        description = "Auto-generated opcode signature for LBAI.sys"
        sha256 = "8a25a75f82717ae59df41096a4c942bb96dbeeb2f8e02b47a7e68398409d84eb"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 2D 00 ?? ?? ?? 74 2B 83 E8 ?? 74 19 83 F8 ?? 74 07 BF 02 ?? ?? ?? EB 27 48 8B ?? 48 8B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_log1000_sys_8e1e03aa {
    meta:
        description = "Auto-generated opcode signature for log1000.sys"
        sha256 = "8e1e03aabb7d91ced4310eb5bb3101fe45a4d6f4bd03cdc7c6e6b4e9a03192f1"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 3B ?? 77 14 74 45 41 2B ?? 74 40 2B C2 74 3C 83 E8 ?? 74 37 2B C2 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_PBADRV64_sys_f6cb6c4b {
    meta:
        description = "Auto-generated opcode signature for PBADRV64.sys"
        sha256 = "f6cb6c4b5b206e75bc8eb125363b1a095ba24fcc997a10605d59fce44ba8651c"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 3B ?? 0F 87 88 ?? ?? ?? 0F 84 60 ?? ?? ?? 41 B9 ?? ?? ?? ?? 41 3B ?? 0F 87 9C ?? ?? ?? 0F 84 7C ?? ?? ?? 2D 00 ?? ?? ?? 0F 84 57 ?? ?? ?? 83 E8 ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_PCIe_FBR01_sys_c026b01d {
    meta:
        description = "Auto-generated opcode signature for PCIe-FBR01.sys"
        sha256 = "c026b01d384042308cc61290efc82da0704587eba5735e128037bf4f497c4118"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 EA ?? ?? ?? ?? 0F 84 CE ?? ?? ?? 81 EA ?? ?? ?? ?? 0F 84 81 ?? ?? ?? 81 EA ?? ?? ?? ?? 74 7E 81 EA ?? ?? ?? ?? 74 4E 83 EA ?? 74 29 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_Plx6000_NT_sys_2b302764 {
    meta:
        description = "Auto-generated opcode signature for Plx6000_NT.sys"
        sha256 = "2b302764c7317fd08ebdd05e14aa1b6679863e192b6b133a1f5b550b1659b89b"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 83 3D ?? ?? ?? ?? ?? 74 37 8B 84 ?? ?? ?? ?? ?? 89 44 ?? ?? 44 0F ?? ?? ?? ?? 48 8B ?? ?? ?? 44 0F ?? ?? ?? 48 8B ?? ?? ?? 0F B6 50 ?? 48 8B ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_Plx8000_NT_sys_24079671 {
    meta:
        description = "Auto-generated opcode signature for Plx8000_NT.sys"
        sha256 = "24079671dba8bda0ef405ffe33beadf7ef77e9b6fa6697b5445f4c715443ca5b"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 77 48 81 7C ?? ?? ?? ?? ?? ?? 0F 84 33 ?? ?? ?? 8B 44 ?? ?? 2D 00 ?? ?? ?? 89 44 ?? ?? 81 7C ?? ?? ?? ?? ?? ?? 0F 87 E1 ?? ?? ?? 8B 44 ?? ?? 48 8D ?? ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_PlxSvc_2_sys_14b9e640 {
    meta:
        description = "Auto-generated opcode signature for PlxSvc_2.sys"
        sha256 = "14b9e640fa7f09d5b3bed7852defccb1ac1f89f49971db4d4b4599acbbedfeb9"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C8 77 18 74 61 8B C1 41 2B ?? 74 5A 83 E8 ?? 74 55 83 E8 ?? 74 50 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_WinIo64_sys_c4a65722 {
    meta:
        description = "Auto-generated opcode signature for WinIo64.sys"
        sha256 = "c4a657226ccf745b8f1c113888de8063157db157acfd58c86192d15a59a35ecd"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 75 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 E2 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 55 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 C1 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 70 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_QIOMem_sys_6fc84fed {
    meta:
        description = "Auto-generated opcode signature for QIOMem.sys"
        sha256 = "6fc84fed46336559a6c5e7731d1abc81059893c4a1042e07c04d389e46617338"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 2D 30 ?? ?? ?? 74 05 83 E8 ?? 75 3B 8D 87 ?? ?? ?? ?? 50 6A 01 53 FF 15 ?? ?? ?? ?? 85 C0 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_rtbth_sys_bc2c37da {
    meta:
        description = "Auto-generated opcode signature for rtbth.sys"
        sha256 = "bc2c37da8ee837aaad790bc002a63c93a82470302133dcc4b6ba07e477f09346"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 44 3B ?? 77 71 74 6A 41 8B ?? 2D 02 ?? ?? ?? 74 50 2D FE ?? ?? ?? 74 2B 83 E8 ?? 74 26 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_AsusBSItf_1_sys_b80285de {
    meta:
        description = "Auto-generated opcode signature for AsusBSItf_1.sys"
        sha256 = "b80285de358e5371919438ca3f194ac6f6a921bef40d11579b2e6231ce2b6517"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 68 ?? ?? ?? 41 8D ?? ?? 2B CE 0F 84 C1 ?? ?? ?? 2B CE 0F 84 5E ?? ?? ?? 2B CE 0F 84 BA ?? ?? ?? 2B CE }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_AsusBSItf_sys_44fa1d27 {
    meta:
        description = "Auto-generated opcode signature for AsusBSItf.sys"
        sha256 = "44fa1d275e58ce0b25b88164f1e7286b24ad46a5df49afa009100cf2c4279d33"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 68 ?? ?? ?? 41 8D ?? ?? 2B CE 0F 84 C1 ?? ?? ?? 2B CE 0F 84 5E ?? ?? ?? 2B CE 0F 84 BA ?? ?? ?? 2B CE }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_ASUSSAIO_sys_077174a6 {
    meta:
        description = "Auto-generated opcode signature for ASUSSAIO.sys"
        sha256 = "077174a62a1509a614c71bcb3e4127c4594f33260c1e732c915ea33f61d5e8ef"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3D 40 ?? ?? ?? 0F 84 4F ?? ?? ?? 3D 44 ?? ?? ?? 0F 84 36 ?? ?? ?? 3D 68 ?? ?? ?? 0F 84 FD ?? ?? ?? 3D 70 ?? ?? ?? 0F 84 A9 ?? ?? ?? 3D 74 ?? ?? ?? 0F 84 80 ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_1_sys_32ab7ed3 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_1.sys"
        sha256 = "32ab7ed356988fc3b153a414bf7ad6ed3319e8005a6b9685544e525b4da5e526"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_2_sys_116b3e7e {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_2.sys"
        sha256 = "116b3e7e39fcdc99f42e0c72d274596bc07152701092eda069a2d8b81518dcce"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_3_sys_dc31be84 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_3.sys"
        sha256 = "dc31be84f09671aa95c5c15ac0dd2ff5a5bae399b4756e81595c16549f0c9268"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_6_sys_c9eab2a2 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_6.sys"
        sha256 = "c9eab2a2c880d21d80002d6cccb5f05a848fd8367576ded310a71272bf04cb68"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_7_sys_034dc944 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_7.sys"
        sha256 = "034dc94469620ed716ae6db6ff34ee4e3df7dc15d8bd8288b97747435d13aa62"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_sys_315f5675 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a.sys"
        sha256 = "315f56751306b5e9e0bc9361427794dd06acfc624adb02d9b245f6d2bbb9f40d"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_atdcm64a_8_sys_bfbbd8d8 {
    meta:
        description = "Auto-generated opcode signature for atdcm64a_8.sys"
        sha256 = "bfbbd8d82383d118204e5fab4e2965b1da334ee11c96ec512ac7368ad35fa645"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C1 0F 87 53 ?? ?? ?? 0F 84 7E ?? ?? ?? 2D 04 ?? ?? ?? 0F 84 CE ?? ?? ?? 2D 18 ?? ?? ?? 0F 84 24 ?? ?? ?? 83 E8 ?? 0F 84 A9 ?? ?? ?? 45 8D ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_1_sys_7cc556e2 {
    meta:
        description = "Auto-generated opcode signature for brcmplus_1.sys"
        sha256 = "7cc556e251dfc3b6328819f44cd23ef8f291159e6d504378810edeca61026195"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 D1 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 B9 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 A0 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 77 81 FA ?? ?? ?? ?? 74 65 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_ATSwpDrv_sys_132fd1b8 {
    meta:
        description = "Auto-generated opcode signature for ATSwpDrv.sys"
        sha256 = "132fd1b8f1a26e02579565f8434047f98e3e78f9850ce782b172a8e8e284bc4e"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 0F 87 97 ?? ?? ?? 81 FD ?? ?? ?? ?? 74 68 8B C5 2D 74 ?? ?? ?? 0F 84 17 ?? ?? ?? 83 E8 ?? 74 0E 83 E8 ?? 74 09 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_3_sys_96939262 {
    meta:
        description = "Auto-generated opcode signature for brcmplus_3.sys"
        sha256 = "9693926263f3c8f0caf262eb9322c95abb45ddb664be5b0fad083821e6d4f261"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 D1 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 B9 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 A0 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 77 81 FA ?? ?? ?? ?? 74 65 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_4_sys_df24d476 {
    meta:
        description = "Auto-generated opcode signature for brcmplus_4.sys"
        sha256 = "df24d4767bd29ab4b5fe955d690ebf92de44d2080d861d7448056139e76fb29f"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_5_sys_6976d926 {
    meta:
        description = "Auto-generated opcode signature for brcmplus_5.sys"
        sha256 = "6976d9267b78702f95fd4506fb3061e83659bc0412772964a55415ec65256853"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_bsitf_1_sys_517201d0 {
    meta:
        description = "Auto-generated opcode signature for bsitf_1.sys"
        sha256 = "517201d0f304c6644d79358f9cb587147bf71991923e15fe856f8dfb6731e58c"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 AD ?? ?? ?? 45 8D ?? ?? 41 2B ?? 0F 84 E0 ?? ?? ?? 41 2B ?? 0F 84 76 ?? ?? ?? 41 2B ?? 0F 84 D1 ?? ?? ?? 41 2B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_bsitf_2_sys_f743bec7 {
    meta:
        description = "Auto-generated opcode signature for bsitf_2.sys"
        sha256 = "f743bec7528848f6ae893eff849be21463dc78d2decfd7bcf50f165d2e03f1dd"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 65 ?? ?? ?? 41 8D ?? ?? 2B CE 0F 84 C3 ?? ?? ?? 2B CE 0F 84 60 ?? ?? ?? 2B CE 0F 84 BC ?? ?? ?? 2B CE }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_brcmplus_sys_feb59a73 {
    meta:
        description = "Auto-generated opcode signature for brcmplus.sys"
        sha256 = "feb59a7398788cb4e720cc7f48a5f85a491464114830faa9e5419d94055b6839"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_bsitf_sys_4f6dbdac {
    meta:
        description = "Auto-generated opcode signature for bsitf.sys"
        sha256 = "4f6dbdacac45fac1d0f3ae68cd5303bb79d3c4f12b5a8ed9e5d3c1fd66a5bd54"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 E9 ?? ?? ?? ?? 0F 84 AD ?? ?? ?? 45 8D ?? ?? 41 2B ?? 0F 84 E0 ?? ?? ?? 41 2B ?? 0F 84 76 ?? ?? ?? 41 2B ?? 0F 84 D1 ?? ?? ?? 41 2B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_CorsairGamingAudio64_sys_a9be099b {
    meta:
        description = "Auto-generated opcode signature for CorsairGamingAudio64.sys"
        sha256 = "a9be099b7a5f590d95bfd4973d873e59d92b7e3560bf4f011f4d4eb8d0c7d92d"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 85 C0 79 15 89 47 ?? 48 83 ?? ?? ?? 33 D2 48 8B ?? FF 15 ?? ?? ?? ?? EB 42 48 85 ?? 74 14 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_DDDriver64Dcsa_1_sys_3077a0ea {
    meta:
        description = "Auto-generated opcode signature for DDDriver64Dcsa_1.sys"
        sha256 = "3077a0ea649d914cce40e2f84d31387b1790fd343264d8f8ac2e4802d1ba8633"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B CA 0F 87 45 ?? ?? ?? 0F 84 0E ?? ?? ?? 41 B8 ?? ?? ?? ?? 41 3B ?? 0F 84 CB ?? ?? ?? 41 B8 ?? ?? ?? ?? 41 3B ?? 0F 84 81 ?? ?? ?? 81 F9 ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_elxplus_1_sys_08641b71 {
    meta:
        description = "Auto-generated opcode signature for elxplus_1.sys"
        sha256 = "08641b71a84741c4c8ca2608dd24c5f8caa1f76d08317cd345a3ee9bbb766161"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 D1 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 B9 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 A0 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 77 81 FA ?? ?? ?? ?? 74 65 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_elxplus_3_sys_902f4c05 {
    meta:
        description = "Auto-generated opcode signature for elxplus_3.sys"
        sha256 = "902f4c05d6feb669e7f8f91b1e9904b1470df334aaf37ff45a86e6505b053c7a"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 D1 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 B9 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 A0 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 77 81 FA ?? ?? ?? ?? 74 65 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_elxplus_4_sys_4f6b7abb {
    meta:
        description = "Auto-generated opcode signature for elxplus_4.sys"
        sha256 = "4f6b7abbea49e752483603f9d63be9f32f3696301353ce210d11669088ffee03"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_elxplus_5_sys_52fc9efb {
    meta:
        description = "Auto-generated opcode signature for elxplus_5.sys"
        sha256 = "52fc9efb43c8e8535cff83a564fb958b4ac47a253c97bde81b6ea01cee3a6263"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 FA ?? ?? ?? ?? 0F 84 B7 ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 9F ?? ?? ?? 81 FA ?? ?? ?? ?? 0F 84 86 ?? ?? ?? 81 FA ?? ?? ?? ?? 74 74 81 FA ?? ?? ?? ?? 74 62 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_eWinIo64_1_sys_7f41bc42 {
    meta:
        description = "Auto-generated opcode signature for eWinIo64_1.sys"
        sha256 = "7f41bc42a672bd3c97a3d99e58e9eef050cafedb6362b4afdf0dbcbbc50f1f4e"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 9B ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 08 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 8C ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 18 48 8D ?? ?? ?? ?? ?? E8 ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_eWinIo64_sys_935a5e6f {
    meta:
        description = "Auto-generated opcode signature for eWinIo64.sys"
        sha256 = "935a5e6f452302c0ef1732d75f6d73e9eae8806ade83aec8f0d14b8e36902df3"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 9B ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 08 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 8C ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 18 48 8D ?? ?? ?? ?? ?? E8 ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_fbiosdrv_4_sys_327e2901 {
    meta:
        description = "Auto-generated opcode signature for fbiosdrv_4.sys"
        sha256 = "327e290141625c3e810d741ca106651c5a8eef5dfa6477acc5843d9d80dfc6fa"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 77 59 81 7C ?? ?? ?? ?? ?? ?? 0F 84 0E ?? ?? ?? 81 7C ?? ?? ?? ?? ?? ?? 0F 84 88 ?? ?? ?? 81 7C ?? ?? ?? ?? ?? ?? 0F 84 92 ?? ?? ?? 81 7C ?? ?? ?? ?? ?? ?? 0F 84 9C ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_fbiosdrv_6_sys_2b897fb7 {
    meta:
        description = "Auto-generated opcode signature for fbiosdrv_6.sys"
        sha256 = "2b897fb7344dab8e6cf50e9a29d11ae4452cb81410688c15fccb61350740ff5a"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 74 4A 41 83 ?? ?? 74 3D 41 83 ?? ?? 74 30 41 83 ?? ?? 74 23 41 83 ?? ?? 74 16 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_fpwinio_2_sys_ed0a23bf {
    meta:
        description = "Auto-generated opcode signature for fpwinio_2.sys"
        sha256 = "ed0a23bf76dca9e7fef2cacde30b3cecc95ab72538a76a6181d7ee692d18f195"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 2D ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 B2 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 C9 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 A7 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 19 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_FPWinIo_3_sys_85be339b {
    meta:
        description = "Auto-generated opcode signature for FPWinIo_3.sys"
        sha256 = "85be339b920309eb81c785ffac7903b69959674bad3002e5b9ad941c1b5b00ef"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 58 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 DD ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 F4 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 D2 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 44 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_fpwinio_5_sys_1635672b {
    meta:
        description = "Auto-generated opcode signature for fpwinio_5.sys"
        sha256 = "1635672b229d0a6256557fe89d8bea67c45bfca80846c596022df02a6a7a5f0c"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 2D ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 B2 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 C9 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 A7 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 19 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_LBAI_6_sys_b37c14b8 {
    meta:
        description = "Auto-generated opcode signature for LBAI_6.sys"
        sha256 = "b37c14b8a6642380ba105336888c111207b223af6db68c16de833b1f65c4d4d1"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 2D 00 ?? ?? ?? 74 2B 83 E8 ?? 74 19 83 F8 ?? 74 07 BF 02 ?? ?? ?? EB 27 48 8B ?? 48 8B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_LBAI_8_sys_c42ca207 {
    meta:
        description = "Auto-generated opcode signature for LBAI_8.sys"
        sha256 = "c42ca2076a4b83b675be3fcd5d95f9428073a3f6f5204cba34a6d3e23c198b00"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 2D 00 ?? ?? ?? 74 2B 83 E8 ?? 74 19 83 F8 ?? 74 07 BF 02 ?? ?? ?? EB 27 48 8B ?? 48 8B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_LBAI_sys_8a25a75f {
    meta:
        description = "Auto-generated opcode signature for LBAI.sys"
        sha256 = "8a25a75f82717ae59df41096a4c942bb96dbeeb2f8e02b47a7e68398409d84eb"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 2D 00 ?? ?? ?? 74 2B 83 E8 ?? 74 19 83 F8 ?? 74 07 BF 02 ?? ?? ?? EB 27 48 8B ?? 48 8B ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_log1000_sys_8e1e03aa {
    meta:
        description = "Auto-generated opcode signature for log1000.sys"
        sha256 = "8e1e03aabb7d91ced4310eb5bb3101fe45a4d6f4bd03cdc7c6e6b4e9a03192f1"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 3B ?? 77 14 74 45 41 2B ?? 74 40 2B C2 74 3C 83 E8 ?? 74 37 2B C2 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_PBADRV64_sys_f6cb6c4b {
    meta:
        description = "Auto-generated opcode signature for PBADRV64.sys"
        sha256 = "f6cb6c4b5b206e75bc8eb125363b1a095ba24fcc997a10605d59fce44ba8651c"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 3B ?? 0F 87 88 ?? ?? ?? 0F 84 60 ?? ?? ?? 41 B9 ?? ?? ?? ?? 41 3B ?? 0F 87 9C ?? ?? ?? 0F 84 7C ?? ?? ?? 2D 00 ?? ?? ?? 0F 84 57 ?? ?? ?? 83 E8 ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_PCIe_FBR01_sys_c026b01d {
    meta:
        description = "Auto-generated opcode signature for PCIe-FBR01.sys"
        sha256 = "c026b01d384042308cc61290efc82da0704587eba5735e128037bf4f497c4118"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 81 EA ?? ?? ?? ?? 0F 84 CE ?? ?? ?? 81 EA ?? ?? ?? ?? 0F 84 81 ?? ?? ?? 81 EA ?? ?? ?? ?? 74 7E 81 EA ?? ?? ?? ?? 74 4E 83 EA ?? 74 29 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_Plx6000_NT_sys_2b302764 {
    meta:
        description = "Auto-generated opcode signature for Plx6000_NT.sys"
        sha256 = "2b302764c7317fd08ebdd05e14aa1b6679863e192b6b133a1f5b550b1659b89b"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 83 3D ?? ?? ?? ?? ?? 74 37 8B 84 ?? ?? ?? ?? ?? 89 44 ?? ?? 44 0F ?? ?? ?? ?? 48 8B ?? ?? ?? 44 0F ?? ?? ?? 48 8B ?? ?? ?? 0F B6 50 ?? 48 8B ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_Plx8000_NT_sys_24079671 {
    meta:
        description = "Auto-generated opcode signature for Plx8000_NT.sys"
        sha256 = "24079671dba8bda0ef405ffe33beadf7ef77e9b6fa6697b5445f4c715443ca5b"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 77 48 81 7C ?? ?? ?? ?? ?? ?? 0F 84 33 ?? ?? ?? 8B 44 ?? ?? 2D 00 ?? ?? ?? 89 44 ?? ?? 81 7C ?? ?? ?? ?? ?? ?? 0F 87 E1 ?? ?? ?? 8B 44 ?? ?? 48 8D ?? ?? ?? ?? ?? }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_PlxSvc_2_sys_14b9e640 {
    meta:
        description = "Auto-generated opcode signature for PlxSvc_2.sys"
        sha256 = "14b9e640fa7f09d5b3bed7852defccb1ac1f89f49971db4d4b4599acbbedfeb9"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 3B C8 77 18 74 61 8B C1 41 2B ?? 74 5A 83 E8 ?? 74 55 83 E8 ?? 74 50 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_WinIo64_sys_c4a65722 {
    meta:
        description = "Auto-generated opcode signature for WinIo64.sys"
        sha256 = "c4a657226ccf745b8f1c113888de8063157db157acfd58c86192d15a59a35ecd"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 41 81 ?? ?? ?? ?? ?? 0F 84 75 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 E2 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 55 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 0F 84 C1 ?? ?? ?? 41 81 ?? ?? ?? ?? ?? 74 70 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_QIOMem_sys_6fc84fed {
    meta:
        description = "Auto-generated opcode signature for QIOMem.sys"
        sha256 = "6fc84fed46336559a6c5e7731d1abc81059893c4a1042e07c04d389e46617338"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 2D 30 ?? ?? ?? 74 05 83 E8 ?? 75 3B 8D 87 ?? ?? ?? ?? 50 6A 01 53 FF 15 ?? ?? ?? ?? 85 C0 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}


rule Auto_BYOVD_rtbth_sys_bc2c37da {
    meta:
        description = "Auto-generated opcode signature for rtbth.sys"
        sha256 = "bc2c37da8ee837aaad790bc002a63c93a82470302133dcc4b6ba07e477f09346"
        author = "pipeline-yara-generator"
    strings:
        $opcodes = { 44 3B ?? 77 71 74 6A 41 8B ?? 2D 02 ?? ?? ?? 74 50 2D FE ?? ?? ?? 74 2B 83 E8 ?? 74 26 }
    condition:
        uint16(0) == 0x5A4D and $opcodes
}

