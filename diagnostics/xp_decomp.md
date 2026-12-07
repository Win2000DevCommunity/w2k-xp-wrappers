## evidence_id

ev_0a54c2c952f0d1abf4464468a9907551bfd146022dd0fbfd695b2b2c9556bba2

## subject.name

xp_rpcrt4.dll

## subject.digest

| Key    | Value                                                            |
|--------|------------------------------------------------------------------|
| sha256 | c3987403cc6bcc21a8513cc3007002c57bc702bb3035c64d33bacbbfd8484f51 |

## subject.local_path

/tmp/claude-0/rpcre/xp_rpcrt4.dll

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

| Key       | Value                         |
|-----------|-------------------------------|
| procedure | I_RpcBindingInqLocalClientPID |

## raw_result.value


RPC_STATUS I_RpcBindingInqLocalClientPID(RPC_BINDING_HANDLE Binding,ulong *Pid)

{
  int iVar1;
  RPC_STATUS RVar2;
  undefined4 *puVar3;
  
                    /* 0x1a5b3  35  I_RpcBindingInqLocalClientPID */
  if (DAT_77efb0dc == 0) {
    FUN_77e7abbd();
    RVar2 = FUN_77e968a7();
    return RVar2;
  }
  if (Binding == (RPC_BINDING_HANDLE)0x0) {
    puVar3 = FUN_77e78170();
    if (puVar3 == (undefined4 *)0x0) {
      return 0x6bd;
    }
    Binding = (RPC_BINDING_HANDLE)puVar3[4];
    if (Binding == (void *)0x0) {
      RVar2 = FUN_77e968b4();
      return RVar2;
    }
  }
  iVar1 = FUN_77e7818a(Binding,0x2000);
  if (iVar1 == 0) {
    *Pid = *(ulong *)((int)Binding + 0xb0);
    RVar2 = 0;
  }
  else {
    RVar2 = 0x6a6;
  }
  return RVar2;
}



## raw_result.limitations

Ghidra Listing reports a terminal call at 0x77e968a5 to 0x77e968b4 FUN_77e968b4 (external=false, thunk=false, hasNoReturn=false); fallthrough is excluded by Ghidra's flow model. The reason for the terminal flow is not established by this observation.

## normalized_result


RPC_STATUS I_RpcBindingInqLocalClientPID(RPC_BINDING_HANDLE Binding,ulong *Pid)

{
  int iVar1;
  RPC_STATUS RVar2;
  undefined4 *puVar3;
  
                    /* 0x1a5b3  35  I_RpcBindingInqLocalClientPID */
  if (DAT_77efb0dc == 0) {
    FUN_77e7abbd();
    RVar2 = FUN_77e968a7();
    return RVar2;
  }
  if (Binding == (RPC_BINDING_HANDLE)0x0) {
    puVar3 = FUN_77e78170();
    if (puVar3 == (undefined4 *)0x0) {
      return 0x6bd;
    }
    Binding = (RPC_BINDING_HANDLE)puVar3[4];
    if (Binding == (void *)0x0) {
      RVar2 = FUN_77e968b4();
      return RVar2;
    }
  }
  iVar1 = FUN_77e7818a(Binding,0x2000);
  if (iVar1 == 0) {
    *Pid = *(ulong *)((int)Binding + 0xb0);
    RVar2 = 0;
  }
  else {
    RVar2 = 0x6a6;
  }
  return RVar2;
}



## confidence

observed

## authority

shipped-artifact

## environment

null

## limitations

The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.,The imported Program and temporary project are ephemeral and deleted on close. Annotation operations edit session database metadata; original executable bytes are never written.,Cancelling an active Ghidra request terminates its ephemeral database and discards session annotations. The selected target remains open; the next provider query imports the original artifact again.,Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.,Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.,External functions and functions without an analyzable body return null; other decompiler failures remain explicit.,Ghidra Listing reports a terminal call at 0x77e968a5 to 0x77e968b4 FUN_77e968b4 (external=false, thunk=false, hasNoReturn=false); fallthrough is excluded by Ghidra's flow model. The reason for the terminal flow is not established by this observation.,The Ghidra Program references PDB rpcrt4.pdb (GUID ccd4fe9b-704e-48b6-b8a1-2f31e112aa6f, age (hex) 2, signature unknown, version RSDS); Ghidra reports load state unknown. Original names and types may be missing; an empty name search does not prove a procedure is absent. Use list_procedures and address-based analysis to inspect recovered functions. REA does not admit a caller-selected PDB companion.

## relationship_coverage

null

## locations



## evidence_links

