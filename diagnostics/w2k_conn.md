## evidence_id

ev_43ebab517c6e6f64647bdfc6472e2a19c1774128f44a0f203bcff4f1595604f0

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
| procedure | 0x77d4b9ed |

## raw_result.value


void __thiscall FUN_77d4b9ed(void *this,uint param_1)

{
  void *this_00;
  int *piVar1;
  uint uVar2;
  uint uVar3;
  ushort uVar4;
  int local_8;
  
  uVar3 = param_1;
  local_8 = 0;
  this_00 = (void *)FUN_77d5bf45(0x138);
  if (this_00 == (void *)0x0) {
    piVar1 = (int *)0x0;
  }
  else {
    piVar1 = FUN_77d4bae2(this_00,this,&local_8);
  }
  if (piVar1 != (int *)0x0) {
    if (local_8 == 0) {
      RtlEnterCriticalSection((int)this + 0x40);
      uVar2 = FUN_77d4f840((void *)((int)this + 0x68),(int)piVar1);
      *(short *)(piVar1 + 8) = (short)uVar2;
      *(int *)((int)this + 0x84) = *(int *)((int)this + 0x84) + 1;
      uVar4 = (ushort)((ulonglong)(*(ushort *)((int)this + 0x8c) + 1) % 0x7fff);
      *(ushort *)((int)this + 0x8c) = uVar4;
      *(ushort *)(piVar1 + 0x15) = uVar4;
      RtlLeaveCriticalSection((int)this + 0x40);
      if (*(ushort *)(piVar1 + 8) != 0xffffffff) {
        if (*(char *)(param_1 + 0x4c) != '\0') {
          *(undefined1 *)(param_1 + 0xe3) = 0;
          local_8 = FUN_77d4d57d((wchar_t *)(param_1 + 0x60),*(undefined4 *)(param_1 + 0x1c),
                                 (undefined4 *)(param_1 + 0x58));
          if (local_8 != 0) {
            FUN_77d69481();
            return;
          }
        }
        *(undefined4 *)(param_1 + 0x48) = 0;
        param_1 = CONCAT22((short)piVar1[0x15],(short)piVar1[8]) | 0x80000000;
        uVar3 = NtAcceptConnectPort(piVar1 + 9,param_1,uVar3,1,0,0);
        if (((uVar3 & 0xc0000000) != 0xc0000000) &&
           (uVar3 = NtCompleteConnectPort(piVar1[9]), (uVar3 & 0xc0000000) != 0xc0000000)) {
          return;
        }
        FUN_77d441a6((uint)piVar1);
        return;
      }
      RtlEnterCriticalSection((int)this + 0x40);
      *(int *)((int)this + 0x84) = *(int *)((int)this + 0x84) + -1;
      RtlLeaveCriticalSection((int)this + 0x40);
    }
    (**(code **)(*piVar1 + 4))(1);
  }
  FUN_77d7c752(param_1,0xe);
  return;
}



## raw_result.limitations

Ghidra Listing reports a terminal call at 0x77d4d86c to 0x77d69481 FUN_77d69481 (external=false, thunk=false, hasNoReturn=false); fallthrough is excluded by Ghidra's flow model. The reason for the terminal flow is not established by this observation.

## normalized_result


void __thiscall FUN_77d4b9ed(void *this,uint param_1)

{
  void *this_00;
  int *piVar1;
  uint uVar2;
  uint uVar3;
  ushort uVar4;
  int local_8;
  
  uVar3 = param_1;
  local_8 = 0;
  this_00 = (void *)FUN_77d5bf45(0x138);
  if (this_00 == (void *)0x0) {
    piVar1 = (int *)0x0;
  }
  else {
    piVar1 = FUN_77d4bae2(this_00,this,&local_8);
  }
  if (piVar1 != (int *)0x0) {
    if (local_8 == 0) {
      RtlEnterCriticalSection((int)this + 0x40);
      uVar2 = FUN_77d4f840((void *)((int)this + 0x68),(int)piVar1);
      *(short *)(piVar1 + 8) = (short)uVar2;
      *(int *)((int)this + 0x84) = *(int *)((int)this + 0x84) + 1;
      uVar4 = (ushort)((ulonglong)(*(ushort *)((int)this + 0x8c) + 1) % 0x7fff);
      *(ushort *)((int)this + 0x8c) = uVar4;
      *(ushort *)(piVar1 + 0x15) = uVar4;
      RtlLeaveCriticalSection((int)this + 0x40);
      if (*(ushort *)(piVar1 + 8) != 0xffffffff) {
        if (*(char *)(param_1 + 0x4c) != '\0') {
          *(undefined1 *)(param_1 + 0xe3) = 0;
          local_8 = FUN_77d4d57d((wchar_t *)(param_1 + 0x60),*(undefined4 *)(param_1 + 0x1c),
                                 (undefined4 *)(param_1 + 0x58));
          if (local_8 != 0) {
            FUN_77d69481();
            return;
          }
        }
        *(undefined4 *)(param_1 + 0x48) = 0;
        param_1 = CONCAT22((short)piVar1[0x15],(short)piVar1[8]) | 0x80000000;
        uVar3 = NtAcceptConnectPort(piVar1 + 9,param_1,uVar3,1,0,0);
        if (((uVar3 & 0xc0000000) != 0xc0000000) &&
           (uVar3 = NtCompleteConnectPort(piVar1[9]), (uVar3 & 0xc0000000) != 0xc0000000)) {
          return;
        }
        FUN_77d441a6((uint)piVar1);
        return;
      }
      RtlEnterCriticalSection((int)this + 0x40);
      *(int *)((int)this + 0x84) = *(int *)((int)this + 0x84) + -1;
      RtlLeaveCriticalSection((int)this + 0x40);
    }
    (**(code **)(*piVar1 + 4))(1);
  }
  FUN_77d7c752(param_1,0xe);
  return;
}



## confidence

observed

## authority

shipped-artifact

## environment

null

## limitations

The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.,The imported Program and temporary project are ephemeral and deleted on close. Annotation operations edit session database metadata; original executable bytes are never written.,Cancelling an active Ghidra request terminates its ephemeral database and discards session annotations. The selected target remains open; the next provider query imports the original artifact again.,Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.,Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.,External functions and functions without an analyzable body return null; other decompiler failures remain explicit.,Ghidra Listing reports a terminal call at 0x77d4d86c to 0x77d69481 FUN_77d69481 (external=false, thunk=false, hasNoReturn=false); fallthrough is excluded by Ghidra's flow model. The reason for the terminal flow is not established by this observation.

## relationship_coverage

null

## locations



## evidence_links

