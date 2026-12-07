## evidence_id

ev_f0f04f34a0b1180ec59b8e73b51159d442a6753fdd093410a41b23661dcb38c3

## subject.name

msi.dll

## subject.digest

| Key    | Value                                                            |
|--------|------------------------------------------------------------------|
| sha256 | 13742a97d7b5910026f0c6cff9e36920a63e04cfb7f63a30ccd4ac92a1cc88eb |

## subject.local_path

/tmp/claude-0/kb893803/extract/msi.dll

## subject.format

pe

## subject.architecture

x86

## provider

| Key     | Value  |
|---------|--------|
| id      | ghidra |
| name    | Ghidra |
| version | 12.1.4 |

## analysis_profile.provider

| Key     | Value  |
|---------|--------|
| id      | ghidra |
| name    | Ghidra |
| version | 12.1.4 |

## analysis_profile.parameters.target_kind

executable

## analysis_profile.parameters.target_format

pe

## analysis_profile.parameters.executable_role

shared-library

## analysis_profile.parameters.managed

false

## analysis_profile.parameters.native_aot_metadata

| Key                  | Value                       |
|----------------------|-----------------------------|
| contract_revision    | rtr-9.1-x64-pe-read-only-v5 |
| source_bytes         | 134217728                   |
| work_units           | 67108864                    |
| working_memory_bytes | 67108864                    |
| report_bytes         | 4194304                     |

## analysis_profile.parameters.architecture

x86

## analysis_profile.parameters.available_architectures

x86

## analysis_profile.parameters.import_mode

ephemeral-source-immutable

## analysis_profile.parameters.pdb_observations

program-info-v5

## analysis_profile.parameters.annotation_policy

atomic-function-entry-metadata-v1

## analysis_profile.parameters.load_image_observations

source-mappings-entry-context-v2

## analysis_profile.parameters.function_body_evidence

complete-inclusive-ranges-v1

## analysis_profile.parameters.function_references

complete-body-and-entry-reference-manager-v2

## analysis_profile.parameters.call_relationship_coverage

function-body-call-coverage-v5

## analysis_profile.parameters.function_dossier_coverage

observed-facets-and-call-relationships-v1

## analysis_profile.parameters.string_inventory_evidence

defined-data-coverage-v1

## analysis_profile.parameters.location_resolution

explicit-address-exact-entry-symbol-first-v3

## analysis_profile.parameters.procedure_file_offset_resolution

address-first-unique-target-source-mapping-v2

## analysis_profile.parameters.instruction_flow_evidence

decoded-return-pcode-v1

## analysis_profile.parameters.instruction_references

exact-address-incoming-without-synthetic-entry-v2

## analysis_profile.parameters.function_boundary_observations

ghidra-function-boundary-limitations-v4

## analysis_profile.parameters.no_return_repair

returning-imports-decoded-return-v2

## analysis_profile.parameters.process_launch

inspected-jvm-launch-support-v1

## analysis_profile.parameters.jump_table_evidence

typed-case-default-blocks-v1

## analysis_profile.parameters.decompiler_jump_loads

true

## analysis_profile.parameters.loader

auto-from-header

## analysis_profile.parameters.language_id

auto-from-header

## analysis_profile.parameters.compiler_spec_id

auto-default

## analysis_profile.parameters.analyzer_preset

ghidra-default

## analysis_profile.digest

5fb8141f282b82b7a78df6b2d631f00eb93729605b53b333297ebfb4ff03fe9f

## predicate_type

rea.analysis

## operation

procedure_pseudo_code

## parameters

| Key       | Value      |
|-----------|------------|
| procedure | 0x746cf485 |

## raw_result.value


/* WARNING: Removing unreachable block (ram,0x746cf59b) */

undefined4
FUN_746cf445(int param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4,undefined4 param_5
            ,undefined4 param_6,undefined4 param_7,undefined4 param_8,undefined4 *param_9)

{
  DWORD DVar1;
  int iVar2;
  BOOL BVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  HWND pHVar6;
  undefined4 uVar7;
  undefined4 extraout_ECX;
  undefined4 extraout_ECX_00;
  undefined4 uVar8;
  MSG local_28;
  int local_c;
  HANDLE local_8;
  
  local_8 = *(HANDLE *)(param_1 + 0x3c);
  while (DVar1 = MsgWaitForMultipleObjects(1,&local_8,0,0xffffffff,0x4ff), DVar1 == 1) {
    while (BVar3 = PeekMessageW(&local_28,(HWND)0x0,0,0,1), BVar3 != 0) {
      TranslateMessage(&local_28);
      DispatchMessageW(&local_28);
    }
  }
  local_c = 0;
  iVar2 = (*(code *)PTR_FUN_747a428c)(0,&local_c);
  if (iVar2 == 0x78) {
    if (DAT_747a0f84 != '\0') goto LAB_746cf531;
    if (5 < DAT_747a0f8c) goto LAB_746cf4d1;
    if (DAT_747a0f8c != 5) goto LAB_746cf531;
    if (1 < DAT_747a0f90) goto LAB_746cf4d1;
    if ((DAT_747a0f90 != 1) || (DAT_747a208c < 0)) goto LAB_746cf531;
  }
  if ((iVar2 != 0) || (local_c != *(int *)(param_1 + 0x50))) {
LAB_746cf4d1:
    if (DAT_747a0fb8 != 0) {
      FUN_7465c317(10,0,0,"Action request rejected - Unknown PID.",&DAT_745eab4c,&DAT_745eab4c,
                   &DAT_745eab4c,&DAT_745eab4c,&DAT_745eab4c,&DAT_745eab4c,0,0);
    }
    return 5;
  }
LAB_746cf531:
  uVar4 = FUN_745f3a48();
  uVar5 = FUN_745f56a2();
  pHVar6 = GetActiveWindow();
  uVar8 = extraout_ECX;
  FUN_745f26cb(param_5);
  uVar7 = extraout_ECX_00;
  FUN_745f26cb(param_4);
  FUN_746ffd73(param_2,param_3,uVar7,uVar8,param_6,pHVar6,param_7,uVar5);
  uVar7 = FUN_745f5603(0,uVar4,param_8);
  *param_9 = uVar7;
  if (*(char *)(param_1 + 0x4c) != '\0') {
    (*(code *)PTR_FUN_747a7c84)(*(undefined4 *)(param_1 + 0x50));
  }
  FUN_745f33bc();
  return 0;
}



## raw_result.limitations



## normalized_result


/* WARNING: Removing unreachable block (ram,0x746cf59b) */

undefined4
FUN_746cf445(int param_1,undefined4 param_2,undefined4 param_3,undefined4 param_4,undefined4 param_5
            ,undefined4 param_6,undefined4 param_7,undefined4 param_8,undefined4 *param_9)

{
  DWORD DVar1;
  int iVar2;
  BOOL BVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  HWND pHVar6;
  undefined4 uVar7;
  undefined4 extraout_ECX;
  undefined4 extraout_ECX_00;
  undefined4 uVar8;
  MSG local_28;
  int local_c;
  HANDLE local_8;
  
  local_8 = *(HANDLE *)(param_1 + 0x3c);
  while (DVar1 = MsgWaitForMultipleObjects(1,&local_8,0,0xffffffff,0x4ff), DVar1 == 1) {
    while (BVar3 = PeekMessageW(&local_28,(HWND)0x0,0,0,1), BVar3 != 0) {
      TranslateMessage(&local_28);
      DispatchMessageW(&local_28);
    }
  }
  local_c = 0;
  iVar2 = (*(code *)PTR_FUN_747a428c)(0,&local_c);
  if (iVar2 == 0x78) {
    if (DAT_747a0f84 != '\0') goto LAB_746cf531;
    if (5 < DAT_747a0f8c) goto LAB_746cf4d1;
    if (DAT_747a0f8c != 5) goto LAB_746cf531;
    if (1 < DAT_747a0f90) goto LAB_746cf4d1;
    if ((DAT_747a0f90 != 1) || (DAT_747a208c < 0)) goto LAB_746cf531;
  }
  if ((iVar2 != 0) || (local_c != *(int *)(param_1 + 0x50))) {
LAB_746cf4d1:
    if (DAT_747a0fb8 != 0) {
      FUN_7465c317(10,0,0,"Action request rejected - Unknown PID.",&DAT_745eab4c,&DAT_745eab4c,
                   &DAT_745eab4c,&DAT_745eab4c,&DAT_745eab4c,&DAT_745eab4c,0,0);
    }
    return 5;
  }
LAB_746cf531:
  uVar4 = FUN_745f3a48();
  uVar5 = FUN_745f56a2();
  pHVar6 = GetActiveWindow();
  uVar8 = extraout_ECX;
  FUN_745f26cb(param_5);
  uVar7 = extraout_ECX_00;
  FUN_745f26cb(param_4);
  FUN_746ffd73(param_2,param_3,uVar7,uVar8,param_6,pHVar6,param_7,uVar5);
  uVar7 = FUN_745f5603(0,uVar4,param_8);
  *param_9 = uVar7;
  if (*(char *)(param_1 + 0x4c) != '\0') {
    (*(code *)PTR_FUN_747a7c84)(*(undefined4 *)(param_1 + 0x50));
  }
  FUN_745f33bc();
  return 0;
}



## confidence

observed

## authority

shipped-artifact

## environment

null

## limitations

The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.,The imported Program and temporary project are ephemeral and deleted on close. Annotation operations edit session database metadata; original executable bytes are never written.,Cancelling an active Ghidra request terminates its ephemeral database and discards session annotations. The selected target remains open; the next provider query imports the original artifact again.,Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.,Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.,External functions and functions without an analyzable body return null; other decompiler failures remain explicit.,The Ghidra Program references PDB msi.pdb (GUID f51a178f-210a-4790-b782-8a9eb7691c10, age (hex) 2, signature unknown, version RSDS); Ghidra reports load state unknown. Original names and types may be missing; an empty name search does not prove a procedure is absent. Use list_procedures and address-based analysis to inspect recovered functions. REA does not admit a caller-selected PDB companion.

## relationship_coverage

null

## locations



## evidence_links

