import math, os, pefile
from typing import Dict, Any, List

# Common high-risk Win32 API imports frequently abused by malware
SUSPICIOUS_IMPORTS = {
    "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "WriteProcessMemory",
    "CreateRemoteThread", "OpenProcess", "GetProcAddress", "LoadLibraryA",
    "LoadLibraryW", "WinExec", "ShellExecuteA", "URLDownloadToFileA",
    "SetWindowsHookExA", "RegSetValueExA", "IsDebuggerPresent",
    "InternetReadFile" #Imports associated with Banking Trojans targetting Internet Explorer
}

SUSPICIOUS_DLLS = {
    "kernel32.dll", "user32.dll", "advapi32.dll", "ws2_32.dll", "wininet.dll"
}


def calculate_entropy(data: bytes) -> float:
    """
    Calculate Shannon Entropy for a byte sequence (0.0 to 8.0). (3.5-5.0 plain text/code; 5.0-6.5 standard compiled binaries (machine code, strings resource blocks))
    High entropy (~7.0 - 8.0) suggests compressed, packed, or encrypted data. (AKA unpredictable, random, highly chaotic data)
    Formula: H(X) = -sum_{i=1}^{n} P(x_i) log_2 P(x_i)
    """
    if not data:
        return 0.0

    entropy = 0.0
    length = len(data)
    
    # Count occurrences of each byte (0-255)
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1

    # Compute probability density
    for count in counts:
        if count > 0:
            p_x = count / length
            entropy -= p_x * math.log2(p_x)

    return round(entropy, 4)


class PEFeatureExtractor:
    """Extracts structural features from PE binaries for ML classification."""

    def __init__(self, filepath: str):
        self.filepath = filepath
        self.pe = None

    def extract(self) -> Dict[str, Any]:
        """
        Parses the file and returns a flat feature dictionary.
        Catches parsing errors gracefully for malformed binaries.
        """
        features: Dict[str, Any] = {}

        try:
            # Fast parsing - loads headers without mapping full memory space
            self.pe = pefile.PE(self.filepath, fast_load=True)
            self.pe.parse_data_directories()

            # 1. Basic File Properties
            features["file_size"] = os.path.getsize(self.filepath)
            
            # 2. DOS & COFF Header Features
            features["e_lfanew"] = self.pe.DOS_HEADER.e_lfanew
            features["machine"] = self.pe.FILE_HEADER.Machine
            features["number_of_sections"] = self.pe.FILE_HEADER.NumberOfSections
            features["time_date_stamp"] = self.pe.FILE_HEADER.TimeDateStamp
            features["characteristics"] = self.pe.FILE_HEADER.Characteristics

            # 3. Optional Header Features
            if hasattr(self.pe, "OPTIONAL_HEADER"):
                opt = self.pe.OPTIONAL_HEADER
                features["magic"] = opt.Magic
                features["size_of_code"] = opt.SizeOfCode
                features["size_of_initialized_data"] = opt.SizeOfInitializedData
                features["size_of_uninitialized_data"] = opt.SizeOfUninitializedData
                features["address_of_entry_point"] = opt.AddressOfEntryPoint
                features["base_of_code"] = opt.BaseOfCode
                features["image_base"] = opt.ImageBase
                features["section_alignment"] = opt.SectionAlignment
                features["file_alignment"] = opt.FileAlignment
                features["major_operating_system_version"] = opt.MajorOperatingSystemVersion
                features["size_of_image"] = opt.SizeOfImage
                features["size_of_headers"] = opt.SizeOfHeaders
                features["subsystem"] = opt.Subsystem
                features["dll_characteristics"] = opt.DllCharacteristics

            # 4. Section Characteristics & Entropy
            sections = self.pe.sections
            features["num_sections"] = len(sections)
            
            entropies = []
            for section in sections:
                # Use get_data() safely to calculate entropy per section
                sec_entropy = calculate_entropy(section.get_data())
                entropies.append(sec_entropy)

            features["entropy_mean"] = round(sum(entropies) / len(entropies), 4) if entropies else 0.0
            features["entropy_max"] = max(entropies) if entropies else 0.0
            features["entropy_min"] = min(entropies) if entropies else 0.0

            # 5. Import Table & Suspicious API Count
            features["suspicious_import_count"], features["suspicious_dll_count"] = self._count_suspicious_imports()

        except pefile.PEFormatError:
            # Malformed/corrupted file or non-PE executable
            features["error_malformed_pe"] = 1
        except Exception as e:
            features["error_general"] = 1
        finally:
            if self.pe:
                self.pe.close()

        return features

    def _count_suspicious_imports(self) -> int:
        """Parses imported DLL functions and counts suspicious API calls."""
        count = 0
        count_dll = 0 
        if not hasattr(self.pe, "DIRECTORY_ENTRY_IMPORT"):
            return count

        for entry in self.pe.DIRECTORY_ENTRY_IMPORT:
            if entry.dll: #Check DLL Names 
                dll_name = entry.dll.decode("utf-8", errors="ignore")
                if dll_name in SUSPICIOUS_DLLS:
                    count_dll += 1

            for imp in entry.imports:
                if imp.name:
                    func_name = imp.name.decode("utf-8", errors="ignore")
                    if func_name in SUSPICIOUS_IMPORTS:
                        count += 1
        return count, count_dll


# Quick usage example
if __name__ == "__main__":
    import sys
    import json

    if len(sys.argv) > 1:
        target_path = sys.argv[1]
        extractor = PEFeatureExtractor(target_path)
        print(extractor)
        extracted_data = extractor.extract()
        print(json.dumps(extracted_data, indent=2))
    else:
        print("Usage: python extractor.py <path_to_exe>")