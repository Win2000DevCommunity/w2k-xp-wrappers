## evidence_id

ev_de86b2a17aed95ce7f11398812356810cd4c84043dd649ff6bd2ffa0bcd9abe0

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

| Key       | Value                     |
|-----------|---------------------------|
| procedure | I_RpcGetCurrentCallHandle |

## raw_result.value


RPC_BINDING_HANDLE I_RpcGetCurrentCallHandle(void)

{
  void *pvVar1;
  int iVar2;
  
                    /* 0x4211b  54  I_RpcGetCurrentCallHandle */
  if (DAT_77da28ec == 0) {
    iVar2 = PerformRpcInitialization();
    if (iVar2 != 0) {
      return (RPC_BINDING_HANDLE)0x0;
    }
  }
  pvVar1 = ReservedForNtRpc;
  if (ReservedForNtRpc == (void *)0x0) {
    pvVar1 = (void *)FUN_77d5c26a();
    if (pvVar1 == (void *)0x0) {
      return (RPC_BINDING_HANDLE)0x0;
    }
  }
  return *(RPC_BINDING_HANDLE *)((int)pvVar1 + 0xc);
}



## raw_result.limitations



## normalized_result


RPC_BINDING_HANDLE I_RpcGetCurrentCallHandle(void)

{
  void *pvVar1;
  int iVar2;
  
                    /* 0x4211b  54  I_RpcGetCurrentCallHandle */
  if (DAT_77da28ec == 0) {
    iVar2 = PerformRpcInitialization();
    if (iVar2 != 0) {
      return (RPC_BINDING_HANDLE)0x0;
    }
  }
  pvVar1 = ReservedForNtRpc;
  if (ReservedForNtRpc == (void *)0x0) {
    pvVar1 = (void *)FUN_77d5c26a();
    if (pvVar1 == (void *)0x0) {
      return (RPC_BINDING_HANDLE)0x0;
    }
  }
  return *(RPC_BINDING_HANDLE *)((int)pvVar1 + 0xc);
}



## confidence

observed

## authority

shipped-artifact

## environment

null

## limitations

The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.,The imported Program and temporary project are ephemeral and deleted on close. Annotation operations edit session database metadata; original executable bytes are never written.,Cancelling an active Ghidra request terminates its ephemeral database and discards session annotations. The selected target remains open; the next provider query imports the original artifact again.,Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.,Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.,External functions and functions without an analyzable body return null; other decompiler failures remain explicit.

## relationship_coverage

null

## locations



## evidence_links

