## evidence_id

ev_053720a2c8a9724ccb529ed0fd9adedc58d7efe6541154c449049a14390f4770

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
| procedure | 0x77d5e6be |

## raw_result.value


/* WARNING: Type propagation algorithm not settling */

void __fastcall FUN_77d5e66c(void *param_1)

{
  char cVar1;
  short sVar2;
  int *piVar3;
  int iVar4;
  void *this;
  uint uVar5;
  bool bVar6;
  undefined1 auStack_128 [260];
  uint local_24 [3];
  undefined1 *local_18;
  uint local_14;
  uint *local_10;
  undefined2 *local_c;
  int *local_8;
  
  local_8 = (int *)0x0;
  local_c = (undefined2 *)0x0;
  local_14 = 0xffffffff;
  local_24[2] = 0xffffffff;
  local_10 = local_24 + 1;
  local_18 = auStack_128;
  local_24[1] = 0x4d2fa200;
LAB_77d5e6a4:
  do {
    while( true ) {
      if ((local_8 == (int *)0x0) &&
         (local_8 = FUN_77d53311(DAT_77da2590,(int *)0x100), local_8 == (int *)0x0)) {
        FUN_77d69387();
        return;
      }
      iVar4 = NtReplyWaitReceivePortEx
                        (*(undefined4 *)((int)param_1 + 0x5c),local_24,local_c,local_8,local_10);
      uVar5 = local_24[0];
      if ((iVar4 != 0x102) && (-1 < iVar4)) break;
      if (((iVar4 == -0x3fffffff) || (iVar4 == -0x3fffffe9)) || (iVar4 == -0x3fffff66)) {
        FUN_77d4db56(500);
      }
      else if (iVar4 == 0x102) {
        RtlEnterCriticalSection((int)param_1 + 0x40);
        if (1 < *(int *)((int)param_1 + 0x60) - *(int *)((int)param_1 + 0x24)) {
          *(int *)((int)param_1 + 0x60) = *(int *)((int)param_1 + 0x60) + -1;
          RtlLeaveCriticalSection((int)param_1 + 0x40);
          bVar6 = local_8 == (int *)0x0;
          goto LAB_77d4e111;
        }
        local_c = (undefined2 *)0x0;
        local_10 = (uint *)0x0;
LAB_77d4e16e:
        RtlLeaveCriticalSection((int)param_1 + 0x40);
      }
      else if (local_c != (undefined2 *)0x0) {
        local_c = (undefined2 *)0x0;
        uVar5 = FUN_77d5ec2c(param_1,local_14);
        if (uVar5 != 0) {
          FUN_77d4b5c6((int)param_1);
          FUN_77d441a6(uVar5);
          FUN_77d5ec9e((int)param_1);
          FUN_77d4b60d((int)param_1);
          FUN_77d4361d();
          return;
        }
      }
    }
    local_10 = local_24 + 1;
    sVar2 = (short)local_8[1];
    if ((sVar2 == 3) || (sVar2 == 1)) {
      if ((local_24[0] & 0x80000000) == 0) {
        piVar3 = (int *)FUN_77d4cd52();
        if (piVar3 != (int *)0x0) {
          FUN_77d4b5c6((int)param_1);
          local_c = (undefined2 *)0x0;
          FUN_77d4ce05((int)piVar3);
          local_8 = (int *)0x0;
          (**(code **)(*piVar3 + 0x10))();
          if (local_c != (undefined2 *)0x0) {
            RtlEnterCriticalSection((int)param_1 + 0x40);
            *(int *)((int)param_1 + 0x24) = *(int *)((int)param_1 + 0x24) + -1;
            goto LAB_77d4e16e;
          }
          iVar4 = FUN_77d4b60d((int)param_1);
          if (iVar4 != 0) {
            return;
          }
        }
        goto LAB_77d5e6a4;
      }
      this = (void *)FUN_77d5ec2c(param_1,local_24[0]);
      if (this != (void *)0x0) {
        local_14 = uVar5;
        cVar1 = (char)local_8[6];
        if (cVar1 == '\x01') {
          uVar5 = FUN_77d5ee97(param_1,local_8,(int)local_18,this,&local_c);
          if (uVar5 != 0) {
            return;
          }
          if (local_c == (undefined2 *)0x0) {
            local_8 = (int *)0x0;
            goto LAB_77d5e6a4;
          }
        }
        else if (cVar1 == '\0') {
          FUN_77d4bc69(this,(short *)local_8);
          local_c = (undefined2 *)0x0;
        }
        else if (cVar1 == '\b') {
          local_c = FUN_77d47d0e(this,(undefined2 *)local_8);
        }
        else if (cVar1 == '\n') {
LAB_77d693cd:
          local_c = (undefined2 *)FUN_77d7c7de((int)this);
        }
        else if (cVar1 == '\v') {
          FUN_77d4b5c6((int)param_1);
          local_c = FUN_77d3b017(this,(undefined2 *)local_8);
          iVar4 = FUN_77d4b60d((int)param_1);
          if (iVar4 != 0) {
            FUN_77d69431();
            return;
          }
        }
        else {
          if ((cVar1 == '\r') || (cVar1 == '\x0f')) goto LAB_77d693cd;
          local_c = (undefined2 *)0x0;
          FUN_77d441a6((uint)this);
        }
        FUN_77d5ec9e((int)param_1);
        goto LAB_77d5e6a4;
      }
      local_c = (undefined2 *)0x0;
      goto LAB_77d5e6a4;
    }
    if (sVar2 == 5) {
      if ((local_24[0] & 0x80000000) == 0) {
        piVar3 = (int *)FUN_77d4cd52();
        if (piVar3 != (int *)0x0) {
          FUN_77d4b5c6((int)param_1);
          FUN_77d43545(piVar3,1);
          (**(code **)(*piVar3 + 0x10))();
          iVar4 = FUN_77d4b60d((int)param_1);
          if (iVar4 != 0) {
            return;
          }
        }
        local_c = (undefined2 *)0x0;
      }
      else {
        uVar5 = FUN_77d5ec2c(param_1,local_24[0]);
        if (uVar5 == 0) {
          local_c = (undefined2 *)0x0;
        }
        else {
          FUN_77d4b5c6((int)param_1);
          FUN_77d441a6(uVar5);
          FUN_77d5ec9e((int)param_1);
          local_c = (undefined2 *)0x0;
          iVar4 = FUN_77d4b60d((int)param_1);
          if (iVar4 != 0) {
            bVar6 = local_8 == (int *)0x0;
LAB_77d4e111:
            if (bVar6) {
              return;
            }
            FUN_77d532af(DAT_77da2590,(int)local_8);
            return;
          }
        }
      }
    }
    else {
      if ((sVar2 != 6) && (sVar2 == 10)) {
        if (local_8[6] == 0) {
          FUN_77d4b5c6((int)param_1);
          FUN_77d4b9ed(param_1,(uint)local_8);
          iVar4 = FUN_77d4b60d((int)param_1);
          if (iVar4 != 0) {
            bVar6 = local_8 == (int *)0x0;
            goto LAB_77d4e111;
          }
        }
        else if (local_8[6] == 1) {
          FUN_77d4d6af((int)local_8);
        }
      }
      local_c = (undefined2 *)0x0;
    }
  } while( true );
}



## raw_result.limitations

Ghidra Listing reports a terminal call at 0x77d3b00d to 0x77d69431 FUN_77d69431 (external=false, thunk=false, hasNoReturn=false); fallthrough is excluded by Ghidra's flow model. The reason for the terminal flow is not established by this observation.

## normalized_result


/* WARNING: Type propagation algorithm not settling */

void __fastcall FUN_77d5e66c(void *param_1)

{
  char cVar1;
  short sVar2;
  int *piVar3;
  int iVar4;
  void *this;
  uint uVar5;
  bool bVar6;
  undefined1 auStack_128 [260];
  uint local_24 [3];
  undefined1 *local_18;
  uint local_14;
  uint *local_10;
  undefined2 *local_c;
  int *local_8;
  
  local_8 = (int *)0x0;
  local_c = (undefined2 *)0x0;
  local_14 = 0xffffffff;
  local_24[2] = 0xffffffff;
  local_10 = local_24 + 1;
  local_18 = auStack_128;
  local_24[1] = 0x4d2fa200;
LAB_77d5e6a4:
  do {
    while( true ) {
      if ((local_8 == (int *)0x0) &&
         (local_8 = FUN_77d53311(DAT_77da2590,(int *)0x100), local_8 == (int *)0x0)) {
        FUN_77d69387();
        return;
      }
      iVar4 = NtReplyWaitReceivePortEx
                        (*(undefined4 *)((int)param_1 + 0x5c),local_24,local_c,local_8,local_10);
      uVar5 = local_24[0];
      if ((iVar4 != 0x102) && (-1 < iVar4)) break;
      if (((iVar4 == -0x3fffffff) || (iVar4 == -0x3fffffe9)) || (iVar4 == -0x3fffff66)) {
        FUN_77d4db56(500);
      }
      else if (iVar4 == 0x102) {
        RtlEnterCriticalSection((int)param_1 + 0x40);
        if (1 < *(int *)((int)param_1 + 0x60) - *(int *)((int)param_1 + 0x24)) {
          *(int *)((int)param_1 + 0x60) = *(int *)((int)param_1 + 0x60) + -1;
          RtlLeaveCriticalSection((int)param_1 + 0x40);
          bVar6 = local_8 == (int *)0x0;
          goto LAB_77d4e111;
        }
        local_c = (undefined2 *)0x0;
        local_10 = (uint *)0x0;
LAB_77d4e16e:
        RtlLeaveCriticalSection((int)param_1 + 0x40);
      }
      else if (local_c != (undefined2 *)0x0) {
        local_c = (undefined2 *)0x0;
        uVar5 = FUN_77d5ec2c(param_1,local_14);
        if (uVar5 != 0) {
          FUN_77d4b5c6((int)param_1);
          FUN_77d441a6(uVar5);
          FUN_77d5ec9e((int)param_1);
          FUN_77d4b60d((int)param_1);
          FUN_77d4361d();
          return;
        }
      }
    }
    local_10 = local_24 + 1;
    sVar2 = (short)local_8[1];
    if ((sVar2 == 3) || (sVar2 == 1)) {
      if ((local_24[0] & 0x80000000) == 0) {
        piVar3 = (int *)FUN_77d4cd52();
        if (piVar3 != (int *)0x0) {
          FUN_77d4b5c6((int)param_1);
          local_c = (undefined2 *)0x0;
          FUN_77d4ce05((int)piVar3);
          local_8 = (int *)0x0;
          (**(code **)(*piVar3 + 0x10))();
          if (local_c != (undefined2 *)0x0) {
            RtlEnterCriticalSection((int)param_1 + 0x40);
            *(int *)((int)param_1 + 0x24) = *(int *)((int)param_1 + 0x24) + -1;
            goto LAB_77d4e16e;
          }
          iVar4 = FUN_77d4b60d((int)param_1);
          if (iVar4 != 0) {
            return;
          }
        }
        goto LAB_77d5e6a4;
      }
      this = (void *)FUN_77d5ec2c(param_1,local_24[0]);
      if (this != (void *)0x0) {
        local_14 = uVar5;
        cVar1 = (char)local_8[6];
        if (cVar1 == '\x01') {
          uVar5 = FUN_77d5ee97(param_1,local_8,(int)local_18,this,&local_c);
          if (uVar5 != 0) {
            return;
          }
          if (local_c == (undefined2 *)0x0) {
            local_8 = (int *)0x0;
            goto LAB_77d5e6a4;
          }
        }
        else if (cVar1 == '\0') {
          FUN_77d4bc69(this,(short *)local_8);
          local_c = (undefined2 *)0x0;
        }
        else if (cVar1 == '\b') {
          local_c = FUN_77d47d0e(this,(undefined2 *)local_8);
        }
        else if (cVar1 == '\n') {
LAB_77d693cd:
          local_c = (undefined2 *)FUN_77d7c7de((int)this);
        }
        else if (cVar1 == '\v') {
          FUN_77d4b5c6((int)param_1);
          local_c = FUN_77d3b017(this,(undefined2 *)local_8);
          iVar4 = FUN_77d4b60d((int)param_1);
          if (iVar4 != 0) {
            FUN_77d69431();
            return;
          }
        }
        else {
          if ((cVar1 == '\r') || (cVar1 == '\x0f')) goto LAB_77d693cd;
          local_c = (undefined2 *)0x0;
          FUN_77d441a6((uint)this);
        }
        FUN_77d5ec9e((int)param_1);
        goto LAB_77d5e6a4;
      }
      local_c = (undefined2 *)0x0;
      goto LAB_77d5e6a4;
    }
    if (sVar2 == 5) {
      if ((local_24[0] & 0x80000000) == 0) {
        piVar3 = (int *)FUN_77d4cd52();
        if (piVar3 != (int *)0x0) {
          FUN_77d4b5c6((int)param_1);
          FUN_77d43545(piVar3,1);
          (**(code **)(*piVar3 + 0x10))();
          iVar4 = FUN_77d4b60d((int)param_1);
          if (iVar4 != 0) {
            return;
          }
        }
        local_c = (undefined2 *)0x0;
      }
      else {
        uVar5 = FUN_77d5ec2c(param_1,local_24[0]);
        if (uVar5 == 0) {
          local_c = (undefined2 *)0x0;
        }
        else {
          FUN_77d4b5c6((int)param_1);
          FUN_77d441a6(uVar5);
          FUN_77d5ec9e((int)param_1);
          local_c = (undefined2 *)0x0;
          iVar4 = FUN_77d4b60d((int)param_1);
          if (iVar4 != 0) {
            bVar6 = local_8 == (int *)0x0;
LAB_77d4e111:
            if (bVar6) {
              return;
            }
            FUN_77d532af(DAT_77da2590,(int)local_8);
            return;
          }
        }
      }
    }
    else {
      if ((sVar2 != 6) && (sVar2 == 10)) {
        if (local_8[6] == 0) {
          FUN_77d4b5c6((int)param_1);
          FUN_77d4b9ed(param_1,(uint)local_8);
          iVar4 = FUN_77d4b60d((int)param_1);
          if (iVar4 != 0) {
            bVar6 = local_8 == (int *)0x0;
            goto LAB_77d4e111;
          }
        }
        else if (local_8[6] == 1) {
          FUN_77d4d6af((int)local_8);
        }
      }
      local_c = (undefined2 *)0x0;
    }
  } while( true );
}



## confidence

observed

## authority

shipped-artifact

## environment

null

## limitations

The session serves operations only after Ghidra reports default auto-analysis complete; incomplete analysis does not expose partial results.,The imported Program and temporary project are ephemeral and deleted on close. Annotation operations edit session database metadata; original executable bytes are never written.,Cancelling an active Ghidra request terminates its ephemeral database and discards session annotations. The selected target remains open; the next provider query imports the original artifact again.,Default-space addresses use lowercase 0x-prefixed hexadecimal; other address spaces use <percent-encoded-space>:0x<hex>.,Pseudocode is Ghidra decompiler output, not original source and not text-equivalent to Hopper output.,External functions and functions without an analyzable body return null; other decompiler failures remain explicit.,Ghidra Listing reports a terminal call at 0x77d3b00d to 0x77d69431 FUN_77d69431 (external=false, thunk=false, hasNoReturn=false); fallthrough is excluded by Ghidra's flow model. The reason for the terminal flow is not established by this observation.

## relationship_coverage

null

## locations



## evidence_links

