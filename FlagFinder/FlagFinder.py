import os
os.environ["PWNLIB_NOTERM"] = "1"
os.environ["PWNLIB_SILENT"] = "1"
import argparse
import time
import base64
import pwn

def check_flag(data: str, method: str, results_by_method: dict, suspects: list, key: str = "ctf{", is_decoded: bool = True) -> bool:
    if isinstance(data, bytes):
        text = data.decode("utf-8", errors="ignore")
    else:
        text = str(data)

    if method in results_by_method:
        results_by_method[method].append(text)

    if key.lower() in text.lower():
        msg = f"MATCH FOUND | TYPE={method} | AFTER_DECODE={is_decoded} | line={text}"
        suspects.append(msg)
        print(f"{'\033[92m'}{msg}{'\033[0m'}")
        return True

    return False


'''
Аннотация к decode_input()
Действуем по порядку:
base64 -> ascii -> xor -> hex

'''


def decode_input(line: str, args, suspects: list, results_by_method: dict, cautions: list):
    # 0. Check line(if already had the flag)
    check_flag(line, "RAW", results_by_method, suspects, args.key, is_decoded=False)

    # 1. Base64
    if "all" in args.methods or "base64" in args.methods:
        try:
            raw_dec = base64.b64decode(line)
            check_flag(raw_dec, "Base64_decode", results_by_method, suspects, args.key)
        except Exception:
            pass  # If string doesn't look like Base64

        try:
            raw_enc = base64.b64encode(line.encode())
            check_flag(raw_enc, "Base64_encode", results_by_method, suspects, args.key)
        except Exception:
            pass

    # 2. Hex
    if "all" in args.methods or "hex" in args.methods:
        try:
            # delete variable prefix 0x and spaces
            clean_hex = line.replace("0x", "").replace(" ", "")
            raw_hex = bytes.fromhex(clean_hex)
            check_flag(raw_hex, "Hex_decode", results_by_method, suspects, args.key)
        except Exception:
            pass

    # 3. XOR
    if "all" in args.methods or "xor" in args.methods:
        if args.xor_key:
            # If user give his key: args.xor_key
            raw_xor = pwn.xor(line.encode(), args.xor_key.encode())
            decoded_text = raw_xor.decode("ascii", errors="ignore")

            if len(decoded_text) == len(line) and decoded_text.isprintable():
                check_flag(f"[key={args.xor_key}] {decoded_text}", "XOR_decode", results_by_method, suspects, args.key)
        else:
            # If doesn't have any key
            for k in range(256):
                raw_xor = pwn.xor(line.encode(), k)
                decoded_text = raw_xor.decode("ascii", errors="ignore")
        
                if len(decoded_text) == len(line) and decoded_text.isprintable():
                    check_flag(f"[key={k}] {decoded_text}", "XOR_decode", results_by_method, suspects, args.key)

    # 4. ASCII
    if "all" in args.methods or "ascii" in args.methods:
        
        raw_line = line.replace(",", " ").split()

        try:
            decoded_text = "".join(chr(int(sym)) for sym in raw_line)
            if decoded_text: # Check if not empty (not "")
                check_flag(decoded_text, "ASCII_decode", results_by_method, suspects, args.key)
        except Exception:
            print(f"{'\033[93m'}[WARNING]: Can't decode to ASCII{'\033[0m'}")
            cautions.append("[WARNING]: Can't decode to ASCII!")


def main(args) -> bool:
    if args.string is not None:
        lines = [args.string]
    else:
        try:
            with open(args.file, "r", encoding="utf-8") as f:
                lines = [line.strip() for line in f if line.strip()]
        except FileNotFoundError:
            print(f"[ERROR]: File {args.file} doesn't found")
            return 1
        
    cautions = [] # All cautions while script working
    if ("xor" in args.methods or "all" in args.methods) and not args.xor_key:
        print(f"{'\033[93m'}[WARNING]: Script doesn't have any key!{'\033[0m'}")
        cautions.append("[WARNING]: Script doesn't have any key!")

    print(f"[WARNING]: Using flag is {args.key}")

    if not(args.nF):
        with open("output.txt", "w", encoding="utf-8") as writeup:
            writeup.write("Options:\n")
            writeup.write(f"Time: {time.time()}\n")
            writeup.write(f"Flag: {args.key}\n")
            writeup.write(f"Methods: {args.methods}\n\n")


            suspects = [] # All suspects with <ctf> flag
            results_by_method = { #All check-up logs
                "Base64_decode": [],
                "Base64_encode": [],
                "ASCII_decode": [],
                "ASCII_encode": [],
                "Hex_decode": [],
                "Hex_encode": [],
                "XOR_decode": [],
            }

            for line in lines:
                decode_input(line, args, suspects, results_by_method, cautions)

            if len(cautions) > 0:
                writeup.write(f"ALL CAUTIONS:\n")
                for i, line in enumerate(cautions):
                    writeup.write(f"{(i + 1):<2}: {line}\n")
            else:
                writeup.write("No any cautions.\n")

            writeup.write(f'All founded suspects:\n')
            for i, line in enumerate(suspects):
                writeup.write(f"{(i + 1):<2}: {line}\n")

            writeup.write("\n\n")
            for method in results_by_method:
                writeup.write(f"Logs of method {method}:\n|\n")
                for i, line in enumerate(results_by_method[method]):
                    writeup.write(f"|-{(i + 1):<3}: {line}\n")
                writeup.write(f"\\{"-" * 20}\n")
        print("File \"output.txt\" sucessfully saved")
        return 0
    else:
        suspects = [] # All suspects with <ctf> flag
        results_by_method = { #All check-up logs
            "Base64_decode": [],
            "Base64_encode": [],
            "ASCII_decode": [],
            "ASCII_encode": [],
            "Hex_decode": [],
            "Hex_encode": [],
            "XOR_decode": [],
        }
        for line in lines:
            decode_input(line, args, suspects, results_by_method, cautions)
            return 0

# Settings for flags and args

parser = argparse.ArgumentParser()

# Mandatory arguments
input_group = parser.add_mutually_exclusive_group(required=True)

input_group.add_argument('-s', '--string', type=str, help="flag for enter a string")
input_group.add_argument('-f', '--file', type=str, help='take current file')

# Optional arguments
parser.add_argument('-m', '--methods',
                    nargs="+",
                    choices=["all", "base64", "ascii", "xor", "hex"],
                    default="all",
                    help="Methods for decode (default is \"all\")")
parser.add_argument("-xk", "--xor-key", type=str, help="Key for XOR decryption")
parser.add_argument("-k", "--key", type=str, default="ctf{", help="Flag for CTF (format flag{)")
parser.add_argument("-nF", "--nF", action="store_true", help="Don't create .txt file")

args = parser.parse_args()
main(args)