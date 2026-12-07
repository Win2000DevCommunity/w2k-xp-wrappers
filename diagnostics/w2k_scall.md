## evidence_id

ev_6e6370733b7d3a6b018de8ad1c1fb2ec9f9d84325c123308f98d567d43c59977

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
| procedure | 0x77d5f0cd |

## raw_result.value


undefined4 __thiscall
FUN_77d5f0cd(void *this,int param_1,undefined4 param_2,uint param_3,undefined4 *param_4)

{
  int *this_00;
  undefined4 *puVar1;
  LONG LVar2;
  int iVar3;
  undefined4 uVar4;
  void *local_8;
  
  *param_4 = 0;
  local_8 = this;
  LVar2 = InterlockedIncrement((LONG *)((int)this + 0x5c));
  if (LVar2 == 1) {
    this_00 = *(int **)((int)this + 0x58);
  }
  else {
    RtlEnterCriticalSection((int)this + 0x7c);
    this_00 = (int *)FUN_77d522ba((void *)((int)this + 0x94),&local_8);
    RtlLeaveCriticalSection((int)this + 0x7c);
    if (this_00 == (int *)0x0) {
      puVar1 = (undefined4 *)FUN_77d5bf45(0x168);
      if (puVar1 == (undefined4 *)0x0) {
        this_00 = (int *)0x0;
      }
      else {
        this_00 = FUN_77d4b669(puVar1);
      }
      if (this_00 == (int *)0x0) {
        uVar4 = FUN_77d4071c();
        return uVar4;
      }
    }
  }
  iVar3 = FUN_77d5f13a(this_00,(int)this,param_1,param_2,param_3);
  if (iVar3 == 0) {
    if (((param_3 & 0x80) != 0) || ((~this_00[0x2c] & 0x40U) != 0)) {
      iVar3 = FUN_77d4d142((int)this_00);
      if (iVar3 != 0) {
        uVar4 = FUN_77d694b8();
        return uVar4;
      }
    }
    *param_4 = this_00;
    uVar4 = 0;
  }
  else {
    if ((this_00 != *(int **)((int)this + 0x58)) && (this_00 != (int *)0x0)) {
      (**(code **)(*this_00 + 4))(1);
      uVar4 = FUN_77d4071c();
      return uVar4;
    }
    uVar4 = 0xe;
  }
  return uVar4;
}



## raw_result.limitations

Ghidra Listing reports a terminal call at 0x77d40716 to 0x77d4071c FUN_77d4071c (external=false, thunk=false, hasNoReturn=false); fallthrough is excluded by Ghidra's flow model. The reason for the terminal flow is not established by this observation.

## normalized_result


undefined4 __thiscall
FUN_77d5f0cd(void *this,int param_1,undefined4 param_2,uint param_3,undefined4 *param_4)

{
  int *this_00;
  undefined4 *puVar1;
  LONG LVar2;
  int iVar3;
  undefined4 uVar4;
  void *local_8;
  
  *param_4 = 0;
  local_8 = this;
  LVar2 = InterlockedIncrement((LONG *)((int)this + 0x5c));
  if (LVar2 == 1) {
    this_00 = *(int **)((int)this + 0x58);
  }
  else {
    RtlEnterCriticalSection((int)this + 0x7c);
    this_00 = (int *)FUN_77d522ba((void *)((int)this + 0x94),&local_8);
    RtlLeaveCriticalSection((int)this + 0x7c);
    if (this_00 == (int *)0x0) {
      puVar1 = (undefined4 *)FUN_77d5bf45(0x168);
      if (puVar1 == (undefined4 *)0x0) {
        this_00 = (int *)0x0;
      }
      else {
        this_00 = FUN_77d4b669(puVar1);
      }
      if (this_00 == (int *)0x0) {
        uVar4 = FUN_77d4071c();
        return uVar4;
      }
    }
  }
  iVar3 = FUN_77d5f13a(this_00,(int)this,param_1,param_2,param_3);
  if (iVar3 == 0) {
    if (((param_3 & 0x80) != 0) || ((~this_00[0x2c] & 0x40U) != 0)) {
      iVar3 = FUN_77d4d142((int)this_00);
      if (iVar3 != 0) {
        uVar4 = FUN_77d694b8();
        return uVar4;
      }
    }
    *param_4 = this_00;
    uVar4 = 0;
  }
  else {
    if ((this_00 != *(int **)((int)this + 0x58)) && (this_00 != (int *)0x0)) {
      (**(code **)(*this_00 + 4))(1);
      uVar4 = FUN_77d4071c();
      return uVar4;
    }
    uVar4 = 0xe;
  }
  return uVar4;
}



## confidence

observed

## authority

shipped-artifact

## environment

null

## limitations

The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.,The imported Program and temporary project are ephemeral and deleted on close. Annotation operations edit session database metadata; original executable bytes are never written.,Cancelling an active Ghidra request terminates its ephemeral database and discards session annotations. The selected target remains open; the next provider query imports the original artifact again.,Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.,Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.,External functions and functions without an analyzable body return null; other decompiler failures remain explicit.,Ghidra Listing reports a terminal call at 0x77d40716 to 0x77d4071c FUN_77d4071c (external=false, thunk=false, hasNoReturn=false); fallthrough is excluded by Ghidra's flow model. The reason for the terminal flow is not established by this observation.

## relationship_coverage

null

## locations



## evidence_links

