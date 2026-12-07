## evidence_id

ev_afbec9365caabc0bf9089ce3e313db5bc4aee72f1c12af4ecd69f834f4b8a3bc

## subject.name

rpcrt4.dll

## subject.digest

| Key    | Value                                                            |
|--------|------------------------------------------------------------------|
| sha256 | 95618dd1d42d0e73fdf97b00807124f6bac1a43e0c22fab7284ea172024d47e8 |

## subject.local_path

/home/claude/work/ref/w2k/rpcrt4.dll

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
| procedure | 0x77d5ee97 |

## raw_result.value


uint __thiscall FUN_77d5ee97(void *this,int *param_1,int param_2,void *param_3,undefined4 *param_4)

{
  int *piVar1;
  uint uVar2;
  int iVar3;
  int iVar4;
  undefined4 uVar5;
  byte bVar6;
  
  piVar1 = param_1;
  bVar6 = (byte)*(ushort *)((int)param_1 + 0x1a);
  if ((*(int *)((int)this + 0x90) == 0) && (*(int *)(DAT_77da259c + 0x98) == 0)) {
    iVar3 = 0x6bb;
    *param_4 = param_1;
LAB_77d6926d:
    FUN_77d383ea((undefined2 *)piVar1,iVar3,bVar6);
    return 0;
  }
  iVar3 = FUN_77d5f0cd(param_3,(int)param_1,param_2,(uint)*(ushort *)((int)param_1 + 0x1a),&param_1)
  ;
  if (iVar3 != 0) {
    *param_4 = piVar1;
    goto LAB_77d6926d;
  }
  iVar3 = FUN_77d5ed4f(param_1,(short *)piVar1,param_1 + 0x40);
  if (iVar3 == 0) {
    iVar3 = (int)this + 0x40;
    RtlEnterCriticalSection(iVar3);
    if ((*(byte *)((int)param_1 + 0xb1) & 4) != 0) {
      iVar4 = FUN_77d4da69(param_3,(int)param_1);
      if (iVar4 == -1) {
        RtlLeaveCriticalSection(iVar3);
        *param_4 = piVar1;
        iVar3 = 4;
        goto LAB_77d6937c;
      }
      if (iVar4 == 1) {
        uVar2 = FUN_77d69284();
        return uVar2;
      }
    }
    *(int *)((int)this + 0x24) = *(int *)((int)this + 0x24) + 1;
    if (*(int *)((int)this + 0x60) <= *(int *)((int)this + 0x24)) {
      iVar4 = FUN_77d4ae85(*(void **)((int)this + 0x3c),&LAB_77d4e0b7,this);
      if (iVar4 != 0) {
        *(int *)((int)this + 0x24) = *(int *)((int)this + 0x24) + -1;
        RtlLeaveCriticalSection(iVar3);
        *param_4 = piVar1;
        iVar3 = 0x6bb;
        goto LAB_77d6937c;
      }
      *(int *)((int)this + 0x60) = *(int *)((int)this + 0x60) + 1;
    }
    RtlLeaveCriticalSection(iVar3);
    *(undefined2 *)(param_2 + 0x1a) = 0;
    FUN_77d5efa4(param_1);
    if (((*(byte *)((int)param_1 + 0xb1) & 4) != 0) &&
       (iVar3 = FUN_77d4daf4(param_3,(int)param_1), iVar3 != 0)) {
      uVar2 = FUN_77d692ac();
      return uVar2;
    }
    iVar3 = (int)this + 0x40;
    RtlEnterCriticalSection(iVar3);
    iVar4 = FUN_77d5f3e6((int)this);
    if (iVar4 == 0) {
      *(int *)((int)this + 0x24) = *(int *)((int)this + 0x24) + -1;
      *(int *)((int)this + 0x60) = *(int *)((int)this + 0x60) + -1;
      RtlLeaveCriticalSection(iVar3);
      FUN_77d4cc0f(param_1);
      return 1;
    }
    iVar4 = (**(code **)(*param_1 + 0x48))();
    if ((iVar4 == 0) || ((~param_1[0x2c] & 0x40U) != 0)) {
      RtlLeaveCriticalSection(iVar3);
      *param_4 = 0;
      FUN_77d4cc0f(param_1);
      RtlEnterCriticalSection(iVar3);
      *(int *)((int)this + 0x24) = *(int *)((int)this + 0x24) + -1;
      RtlLeaveCriticalSection(iVar3);
      return 0;
    }
    *(int *)((int)this + 0x24) = *(int *)((int)this + 0x24) + -1;
    RtlLeaveCriticalSection(iVar3);
    uVar5 = FUN_77d5f601((int)param_1);
    *param_4 = uVar5;
  }
  else {
    *param_4 = piVar1;
LAB_77d6937c:
    FUN_77d383ea((undefined2 *)piVar1,iVar3,bVar6);
  }
  FUN_77d5f409(param_3,param_1);
  return 0;
}



## raw_result.limitations

Ghidra Listing reports a terminal call at 0x77d4da5f to 0x77d69284 FUN_77d69284 (external=false, thunk=false, hasNoReturn=false); fallthrough is excluded by Ghidra's flow model. The reason for the terminal flow is not established by this observation.,Ghidra Listing reports a terminal call at 0x77d4daea to 0x77d692ac FUN_77d692ac (external=false, thunk=false, hasNoReturn=false); fallthrough is excluded by Ghidra's flow model. The reason for the terminal flow is not established by this observation.

## normalized_result


uint __thiscall FUN_77d5ee97(void *this,int *param_1,int param_2,void *param_3,undefined4 *param_4)

{
  int *piVar1;
  uint uVar2;
  int iVar3;
  int iVar4;
  undefined4 uVar5;
  byte bVar6;
  
  piVar1 = param_1;
  bVar6 = (byte)*(ushort *)((int)param_1 + 0x1a);
  if ((*(int *)((int)this + 0x90) == 0) && (*(int *)(DAT_77da259c + 0x98) == 0)) {
    iVar3 = 0x6bb;
    *param_4 = param_1;
LAB_77d6926d:
    FUN_77d383ea((undefined2 *)piVar1,iVar3,bVar6);
    return 0;
  }
  iVar3 = FUN_77d5f0cd(param_3,(int)param_1,param_2,(uint)*(ushort *)((int)param_1 + 0x1a),&param_1)
  ;
  if (iVar3 != 0) {
    *param_4 = piVar1;
    goto LAB_77d6926d;
  }
  iVar3 = FUN_77d5ed4f(param_1,(short *)piVar1,param_1 + 0x40);
  if (iVar3 == 0) {
    iVar3 = (int)this + 0x40;
    RtlEnterCriticalSection(iVar3);
    if ((*(byte *)((int)param_1 + 0xb1) & 4) != 0) {
      iVar4 = FUN_77d4da69(param_3,(int)param_1);
      if (iVar4 == -1) {
        RtlLeaveCriticalSection(iVar3);
        *param_4 = piVar1;
        iVar3 = 4;
        goto LAB_77d6937c;
      }
      if (iVar4 == 1) {
        uVar2 = FUN_77d69284();
        return uVar2;
      }
    }
    *(int *)((int)this + 0x24) = *(int *)((int)this + 0x24) + 1;
    if (*(int *)((int)this + 0x60) <= *(int *)((int)this + 0x24)) {
      iVar4 = FUN_77d4ae85(*(void **)((int)this + 0x3c),&LAB_77d4e0b7,this);
      if (iVar4 != 0) {
        *(int *)((int)this + 0x24) = *(int *)((int)this + 0x24) + -1;
        RtlLeaveCriticalSection(iVar3);
        *param_4 = piVar1;
        iVar3 = 0x6bb;
        goto LAB_77d6937c;
      }
      *(int *)((int)this + 0x60) = *(int *)((int)this + 0x60) + 1;
    }
    RtlLeaveCriticalSection(iVar3);
    *(undefined2 *)(param_2 + 0x1a) = 0;
    FUN_77d5efa4(param_1);
    if (((*(byte *)((int)param_1 + 0xb1) & 4) != 0) &&
       (iVar3 = FUN_77d4daf4(param_3,(int)param_1), iVar3 != 0)) {
      uVar2 = FUN_77d692ac();
      return uVar2;
    }
    iVar3 = (int)this + 0x40;
    RtlEnterCriticalSection(iVar3);
    iVar4 = FUN_77d5f3e6((int)this);
    if (iVar4 == 0) {
      *(int *)((int)this + 0x24) = *(int *)((int)this + 0x24) + -1;
      *(int *)((int)this + 0x60) = *(int *)((int)this + 0x60) + -1;
      RtlLeaveCriticalSection(iVar3);
      FUN_77d4cc0f(param_1);
      return 1;
    }
    iVar4 = (**(code **)(*param_1 + 0x48))();
    if ((iVar4 == 0) || ((~param_1[0x2c] & 0x40U) != 0)) {
      RtlLeaveCriticalSection(iVar3);
      *param_4 = 0;
      FUN_77d4cc0f(param_1);
      RtlEnterCriticalSection(iVar3);
      *(int *)((int)this + 0x24) = *(int *)((int)this + 0x24) + -1;
      RtlLeaveCriticalSection(iVar3);
      return 0;
    }
    *(int *)((int)this + 0x24) = *(int *)((int)this + 0x24) + -1;
    RtlLeaveCriticalSection(iVar3);
    uVar5 = FUN_77d5f601((int)param_1);
    *param_4 = uVar5;
  }
  else {
    *param_4 = piVar1;
LAB_77d6937c:
    FUN_77d383ea((undefined2 *)piVar1,iVar3,bVar6);
  }
  FUN_77d5f409(param_3,param_1);
  return 0;
}



## confidence

observed

## authority

shipped-artifact

## environment

null

## limitations

The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.,The imported Program and temporary project are ephemeral and deleted on close. Annotation operations edit session database metadata; original executable bytes are never written.,Cancelling an active Ghidra request terminates its ephemeral database and discards session annotations. The selected target remains open; the next provider query imports the original artifact again.,Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.,Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.,External functions and functions without an analyzable body return null; other decompiler failures remain explicit.,Ghidra Listing reports a terminal call at 0x77d4da5f to 0x77d69284 FUN_77d69284 (external=false, thunk=false, hasNoReturn=false); fallthrough is excluded by Ghidra's flow model. The reason for the terminal flow is not established by this observation.,Ghidra Listing reports a terminal call at 0x77d4daea to 0x77d692ac FUN_77d692ac (external=false, thunk=false, hasNoReturn=false); fallthrough is excluded by Ghidra's flow model. The reason for the terminal flow is not established by this observation.

## relationship_coverage

null

## locations



## evidence_links

