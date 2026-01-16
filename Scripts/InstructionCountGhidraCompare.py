#!/usr/bin/python3
import argparse
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile

BASE_ADDR = "0x0"

DECOMPILER_SCRIPT_NAME = "DecompileFunction.java"
DECOMPILER_SCRIPT = r"""// Ghidra headless script to decompile a function at a given address.
// @category FEX
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.util.task.ConsoleTaskMonitor;
import java.io.FileWriter;

public class DecompileFunction extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outputPath = args[0];
        Address funcAddr = toAddr(args[1]);

        println("Decompile script start: " + funcAddr);

        Function func = getFunctionAt(funcAddr);
        if (func == null) {
            func = createFunction(funcAddr, null);
        }

        if (func == null) {
            printerr("Failed to create function at " + funcAddr);
            return;
        }

        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        var result = decompiler.decompileFunction(func, 30, new ConsoleTaskMonitor());
        if (!result.decompileCompleted()) {
            printerr("Decompile failed");
            return;
        }

        String cCode = result.getDecompiledFunction().getC();
        try (FileWriter writer = new FileWriter(outputPath)) {
            writer.write(cCode);
        }
        println("Wrote C output to " + outputPath);
    }
}
"""

TYPE_PREAMBLE = """#include <stdint.h>
#include <stdbool.h>
typedef uint8_t undefined1;
typedef uint16_t undefined2;
typedef uint32_t undefined4;
typedef uint64_t undefined8;
typedef uint8_t undefined;
typedef uint8_t byte;
typedef int8_t sbyte;
typedef uint16_t ushort;
typedef uint32_t uint;
typedef uint64_t ulong;
typedef long long longlong;
typedef unsigned long long ulonglong;
typedef long double float10;
"""

INSTRUCTION_LINE_RE = re.compile(r"^\s*[0-9a-fA-F]+:\s")
logger = logging.getLogger(__name__)


def find_executable(candidates):
    for candidate in candidates:
        path = shutil.which(candidate)
        if path:
            return path
    return None


def run_command(args, error_message):
    logger.debug("Running: %s", " ".join(args))
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if result.returncode != 0:
        sys.stderr.write(error_message + f" (exit {result.returncode})\n")
        if result.stdout:
            sys.stderr.write(result.stdout + "\n")
        if result.stderr:
            sys.stderr.write(result.stderr + "\n")
        return None
    return result.stdout


def parse_json(json_path):
    logger.info("Loading JSON: %s", json_path)
    with open(json_path, "r") as json_file:
        return json.load(json_file)


def iter_instructions(json_data):
    bitness = 64
    if "Features" in json_data and "Bitness" in json_data["Features"]:
        bitness = int(json_data["Features"]["Bitness"])

    for key, items in json_data["Instructions"].items():
        if "Skip" in items and str(items["Skip"]).upper() == "YES":
            continue

        expected = items.get("ExpectedInstructionCount")
        if expected is not None:
            expected = int(expected)
        insts = items.get("x86Insts", [key])
        yield bitness, key, expected, insts


def assemble_to_raw(nasm_path, bitness, instructions, output_path, work_dir):
    logger.info("Assembling %d instruction(s) with nasm", len(instructions))
    asm_path = os.path.join(work_dir, "snippet.asm")
    bits_line = "BITS 64\n" if bitness == 64 else "BITS 32\n"
    with open(asm_path, "w") as asm_file:
        asm_file.write(bits_line)
        for inst in instructions:
            asm_file.write(inst + "\n")
        asm_file.write("ret\n")

    cmd = [nasm_path, "-f", "bin", asm_path, "-o", output_path]
    output = run_command(cmd, "nasm failed")
    if output is None:
        return False
    return True


def decompile_with_ghidra(
    ghidra_headless,
    script_dir,
    raw_binary,
    output_c_path,
    bitness,
    work_dir,
    loader_name,
    loader_arg_name,
    loader_arg_value,
):
    logger.info("Starting Ghidra decompile (bitness=%d)", bitness)
    processor = "x86:LE:64:default" if bitness == 64 else "x86:LE:32:default"
    project_dir = os.path.join(work_dir, "ghidra_project")
    project_name = "inst"
    if os.path.exists(project_dir):
        shutil.rmtree(project_dir)
    os.makedirs(project_dir, exist_ok=True)

    script_log = os.path.join(work_dir, "ghidra_script.log")
    app_log = os.path.join(work_dir, "ghidra_app.log")
    cmd = [
        ghidra_headless,
        project_dir,
        project_name,
        "-import",
        raw_binary,
        "-processor",
        processor,
        "-scriptPath",
        script_dir,
        "-scriptlog",
        script_log,
        "-log",
        app_log,
        "-postScript",
        DECOMPILER_SCRIPT_NAME,
        output_c_path,
        BASE_ADDR,
        "-deleteProject",
    ]
    if loader_name:
        cmd.extend(["-loader", loader_name])
        if loader_arg_name and loader_arg_value:
            cmd.extend([f"-loader-{loader_arg_name}", loader_arg_value])
    output = run_command(cmd, "Ghidra decompile failed")
    if output is None:
        return False
    if not os.path.exists(output_c_path):
        if os.path.exists(script_log):
            with open(script_log, "r") as log_file:
                sys.stderr.write("Ghidra script log:\n")
                sys.stderr.write(log_file.read() + "\n")
        if os.path.exists(app_log):
            with open(app_log, "r") as log_file:
                sys.stderr.write("Ghidra app log tail:\n")
                lines = log_file.read().splitlines()
                tail = "\n".join(lines[-200:])
                sys.stderr.write(tail + "\n")
                for line in lines:
                    if "decompile does not exist" in line:
                        sys.exit(
                            "Ghidra decompiler binary is missing. Install the decompiler for your platform or build native components."
                        )
        return False
    return True


def build_c_source(decompiled_c_path, output_c_path):
    logger.info("Wrapping decompiled C")
    with open(decompiled_c_path, "r") as c_file:
        decompiled_c = c_file.read()
    with open(output_c_path, "w") as out_file:
        out_file.write(TYPE_PREAMBLE)
        out_file.write("\n")
        out_file.write(decompiled_c)


def compile_to_object(compiler, opt_level, source_path, object_path):
    logger.info("Compiling with %s %s", compiler, opt_level)
    cmd = [compiler, opt_level, "-std=gnu99", "-c", source_path, "-o", object_path]
    output = run_command(cmd, "Compilation failed")
    if output is None:
        return False
    return True


def count_compiler_instructions(objdump, object_path):
    logger.info("Counting compiler instructions")
    output = run_command([objdump, "-d", object_path], "objdump failed")
    if output is None:
        return None
    count = 0
    for line in output.splitlines():
        if INSTRUCTION_LINE_RE.match(line):
            count += 1
    return count


def main():
    parser = argparse.ArgumentParser(
        description="Compare FEX instruction counts to compiler output from Ghidra decompilation."
    )
    parser.add_argument("json", help="Path to InstructionCountCI JSON file")
    parser.add_argument("--compiler", choices=["clang", "gcc"], help="Force compiler choice")
    parser.add_argument("--ghidra-headless", help="Path to Ghidra analyzeHeadless script")
    parser.add_argument("--opt-level", default="-O3", help="Optimization level (default: -O3)")
    parser.add_argument("--keep-temp", action="store_true", help="Keep temp directory for debugging")
    parser.add_argument("--temp-dir", help="Base temp directory (default: current working directory)")
    parser.add_argument("--ghidra-loader", help="Ghidra loader name (default: auto)")
    parser.add_argument("--ghidra-loader-arg-name", help="Ghidra loader argument name")
    parser.add_argument("--ghidra-loader-arg-value", help="Ghidra loader argument value")
    parser.add_argument("--verbose", action="store_true", help="Enable verbose logging")
    parser.add_argument("--limit", type=int, help="Only process the first N instructions")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
    )

    ghidra_headless = args.ghidra_headless or os.environ.get("GHIDRA_HEADLESS")
    if not ghidra_headless:
        ghidra_headless = find_executable(
            ["analyzeHeadless", "ghidra-analyzeHeadless", "ghidra.analyzeHeadless"]
        )

    if not ghidra_headless:
        sys.exit("Ghidra headless analyzer not found. Set --ghidra-headless or GHIDRA_HEADLESS.")

    compiler = None
    if args.compiler:
        compiler = find_executable([args.compiler])
    else:
        compiler = find_executable(["clang", "gcc"])

    if not compiler:
        sys.exit("No compiler found. Install clang or gcc.")

    nasm_path = find_executable(["nasm"])
    if not nasm_path:
        sys.exit("nasm not found. Install nasm.")

    objdump = find_executable(["objdump", "llvm-objdump"])
    if not objdump:
        sys.exit("objdump not found. Install binutils or llvm.")

    json_data = parse_json(args.json)
    results = []
    errors = []
    temp_base_dir = args.temp_dir or os.getcwd()
    logger.info("Using temp base dir: %s", temp_base_dir)

    try:
        if args.keep_temp:
            work_dir = tempfile.mkdtemp(prefix="fex_ghidra_", dir=temp_base_dir)
            work_dir_ctx = None
        else:
            work_dir_ctx = tempfile.TemporaryDirectory(prefix="fex_ghidra_", dir=temp_base_dir)
            work_dir = work_dir_ctx.__enter__()

        script_dir = os.path.join(work_dir, "scripts")
        os.makedirs(script_dir, exist_ok=True)
        script_path = os.path.join(script_dir, DECOMPILER_SCRIPT_NAME)
        with open(script_path, "w") as script_file:
            script_file.write(DECOMPILER_SCRIPT)

        count_limit = args.limit if args.limit is not None else None
        for index, (bitness, name, expected, insts) in enumerate(iter_instructions(json_data), start=1):
            if count_limit is not None and index > count_limit:
                break
            logger.info("Processing instruction: %s", name)
            raw_bin = os.path.join(work_dir, "snippet.bin")
            decompiled_c = os.path.join(work_dir, "decompiled.c")
            wrapped_c = os.path.join(work_dir, "wrapped.c")
            obj_path = os.path.join(work_dir, "snippet.o")

            if not assemble_to_raw(nasm_path, bitness, insts, raw_bin, work_dir):
                errors.append((name, "nasm failed"))
                continue

            if not decompile_with_ghidra(
                ghidra_headless,
                script_dir,
                raw_bin,
                decompiled_c,
                bitness,
                work_dir,
                args.ghidra_loader,
                args.ghidra_loader_arg_name,
                args.ghidra_loader_arg_value,
            ):
                errors.append((name, "ghidra failed"))
                continue

            build_c_source(decompiled_c, wrapped_c)
            if not compile_to_object(compiler, args.opt_level, wrapped_c, obj_path):
                errors.append((name, "compile failed"))
                continue

            count = count_compiler_instructions(objdump, obj_path)
            if count is None:
                errors.append((name, "objdump failed"))
                continue

            results.append((name, expected, count))

    finally:
        if args.keep_temp:
            print("Temp dir:", work_dir)
        elif "work_dir_ctx" in locals() and work_dir_ctx is not None:
            work_dir_ctx.__exit__(None, None, None)

    better = []
    for name, expected, count in results:
        status = "n/a"
        if expected is not None:
            status = "fewer" if count < expected else "not-fewer"
            if count < expected:
                better.append(name)
        print(f"{name}: fex={expected} compiler={count} result={status}")

    if errors:
        print("\nErrors:")
        for name, error in errors:
            print(f"{name}: {error}")

    if better:
        print("\nCompiler fewer than FEX:")
        for name in better:
            print(name)


if __name__ == "__main__":
    main()
