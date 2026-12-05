# Project name: FlagFinder

A lighweight script for automated files and string decoding. Also can find flags.

## Feautures
* **Multi-format decoding: Supports ASCII, HEX, Base64, XOR**
* **Automated flag detection**
* **Save full decoding in .txt file.**

## Installation
Clone repository and navigate to the folder where the project was saved.
``` bash
git clone ...
cd <>
```
Also need to install pwntools library.
`pip install pwntools`

## Usage
Running with default settings (decode all methods):
``` bash
python FlagFinder.py -f <nameofencodingfile>.txt
```
Running with needed settings:
``` bash
python FlagFinder.py -f <nameofencodingfile>.txt -m ascii base64 
```

### Arguments in the terminal
| Flag | Fullname flag | Description | By default |
| :--- | :--- | :--- | :--- |
| `-h` | `--help` | Output all flags with descriptions | ... |
| `-s` | `--string` | Enter only string in format "encoded string" | ... |
| `-f` | `--file` | Enter name of encoded .txt | ... |
| `-m` | `--methods` | Choose any methods (full in python FlagFinder.exe -m) | "all" |
| `-xk` | `--xor-key` | Key for XOR decryption | ... |
| `-k` | `--key` | Flag for CTF (format flag{) | "ctf{" |
| `-nF` | `--nF` | Don't create .txt file | False |

## Example Output
``` text
[WARNING]: Using flag is ctf{
File "output.txt" sucessfully saved
```

## Disclaimer
This tool is intended only in educational purposes and authorized in CTF competitions only.

## About the Project
I've just started to learn CyberSecurity and CTF competitions, so this tool could contain any mistakes.
Also I've started to learn English, so README can contain any mistakes :) 

## TODO
- [ ] Add Big Integers.
- [ ] Rebuild XOR decoding(I have some troubles in this :)).