// injector_javaw.cpp
// Windows x64 · MSVC: cl /std:c++17 /EHsc injector_javaw.cpp
//
// Inyecta un DLL en javaw.exe con manual mapping remoto (sin LoadLibrary):
//   busca javaw, reserva la imagen en su base preferida, copia secciones,
//   aplica reubicaciones, resuelve imports, protege por sección (nunca RWX),
//   llama a la entry point (CRT → DllMain) con un stub y borra las cabeceras.
//   Con --stomp reutiliza un módulo legítimo ya cargado (module stomping):
//   no reserva memoria, escribe sólo sus secciones y conserva el header
//   del anfitrión.
//
// Uso: injector_javaw.exe <payload.dll> [--stomp <dll.cargada>] [--borrar]

#include <windows.h>
#include <tlhelp32.h>
#include <cstdio>
#include <cstring>
#include <vector>

// ── utilidades ──────────────────────────────────────────────────────────────

static bool LeerArchivo(const char* ruta, std::vector<BYTE>& out)
{
    HANDLE h = CreateFileA(ruta, GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return false;

    LARGE_INTEGER tam{};
    if (!GetFileSizeEx(h, &tam)) { CloseHandle(h); return false; }

    out.resize(static_cast<size_t>(tam.QuadPart));
    DWORD leido = 0;
    const BOOL ok = ReadFile(h, out.data(), static_cast<DWORD>(out.size()), &leido, nullptr);
    CloseHandle(h);
    return ok && static_cast<size_t>(leido) == out.size();
}

static DWORD BuscarProceso(const wchar_t* nombre)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return 0;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe))
    {
        do {
            if (!_wcsicmp(pe.szExeFile, nombre)) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static bool BuscarModulo(DWORD pid, const wchar_t* nombre, LPVOID& base, SIZE_T& tamano)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE)
        return false;

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    bool encontrado = false;
    if (Module32FirstW(snap, &me))
    {
        do {
            if (!_wcsicmp(me.szModule, nombre) || !_wcsicmp(me.szExePath, nombre))
            {
                base = me.modBaseAddr;
                tamano = me.modBaseSize;
                encontrado = true;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return encontrado;
}

static DWORD ProteccionSeccion(DWORD caracteristicas)
{
    if (caracteristicas & IMAGE_SCN_MEM_EXECUTE)
        return (caracteristicas & IMAGE_SCN_MEM_WRITE) ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ;
    if (caracteristicas & IMAGE_SCN_MEM_WRITE)
        return PAGE_READWRITE;
    if (caracteristicas & IMAGE_SCN_MEM_READ)
        return PAGE_READONLY;
    return PAGE_NOACCESS;
}

// ── manual map remoto ──────────────────────────────────────────────────────

static bool Inyectar(DWORD pid, const std::vector<BYTE>& datos, const wchar_t* dllStomp)
{
    BYTE* copia = const_cast<BYTE*>(datos.data()); // solo lectura
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(copia);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
    { printf("[!] no es un PE\n"); return false; }

    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(copia + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    { printf("[!] no es un PE x64\n"); return false; }
    if (!(nt->FileHeader.Characteristics & IMAGE_FILE_DLL))
    { printf("[!] el payload tiene que ser un DLL\n"); return false; }

    const SIZE_T tam = nt->OptionalHeader.SizeOfImage;

    HANDLE proc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
                              PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!proc)
    { printf("[!] OpenProcess: %lu\n", GetLastError()); return false; }

    const bool stomp = dllStomp != nullptr;
    LPVOID remoto = nullptr;

    if (stomp)
    {
        // se reutiliza un módulo legítimo ya cargado: no se reserva nada
        SIZE_T tamHost = 0;
        if (!BuscarModulo(pid, dllStomp, remoto, tamHost))
        {
            printf("[!] %ls no está cargada en javaw\n", dllStomp);
            CloseHandle(proc);
            return false;
        }
        if (tam > tamHost)
        {
            printf("[!] el payload no entra en %ls (%llu > %llu)\n", dllStomp,
                   static_cast<unsigned long long>(tam),
                   static_cast<unsigned long long>(tamHost));
            CloseHandle(proc);
            return false;
        }
        printf("[+] stomp sobre %ls en %p\n", dllStomp, remoto);
    }
    else
    {
        remoto = VirtualAllocEx(proc,
                                reinterpret_cast<LPVOID>(static_cast<ULONG_PTR>(nt->OptionalHeader.ImageBase)),
                                tam, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!remoto)
            remoto = VirtualAllocEx(proc, nullptr, tam, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!remoto)
        {
            printf("[!] VirtualAllocEx: %lu\n", GetLastError());
            CloseHandle(proc);
            return false;
        }
    }

    DWORD viejo = 0;
    auto limpiar = [&]()
    {
        if (!stomp)
            VirtualFreeEx(proc, remoto, 0, MEM_RELEASE);
        CloseHandle(proc);
    };

    // imagen final armada en local
    std::vector<BYTE> imagen(tam, 0);
    memcpy(imagen.data(), copia, nt->OptionalHeader.SizeOfHeaders);

    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec)
    {
        if (!sec->SizeOfRawData)
            continue;
        if (static_cast<size_t>(sec->PointerToRawData) + sec->SizeOfRawData > datos.size())
        {
            printf("[!] sección fuera del archivo\n");
            limpiar();
            return false;
        }
        memcpy(imagen.data() + sec->VirtualAddress, copia + sec->PointerToRawData, sec->SizeOfRawData);
    }

    // reubicaciones
    const ULONG_PTR delta = reinterpret_cast<ULONG_PTR>(remoto) -
                            static_cast<ULONG_PTR>(nt->OptionalHeader.ImageBase);
    auto& rel = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (delta && (!rel.Size || (nt->FileHeader.Characteristics & IMAGE_FILE_RELOCS_STRIPPED)))
    {
        printf("[!] el payload no se puede reubicar\n");
        limpiar();
        return false;
    }
    if (rel.Size)
    {
        auto* bloque = reinterpret_cast<IMAGE_BASE_RELOCATION*>(imagen.data() + rel.VirtualAddress);
        BYTE* fin = reinterpret_cast<BYTE*>(bloque) + rel.Size;
        while (reinterpret_cast<BYTE*>(bloque) + sizeof(IMAGE_BASE_RELOCATION) <= fin &&
               bloque->SizeOfBlock >= sizeof(IMAGE_BASE_RELOCATION))
        {
            const DWORD n = (bloque->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
            auto* entradas = reinterpret_cast<WORD*>(bloque + 1);
            for (DWORD k = 0; k < n; ++k)
            {
                const WORD tipo = entradas[k] >> 12;
                const WORD off  = entradas[k] & 0x0FFF;
                BYTE* p = imagen.data() + bloque->VirtualAddress + off;
                if (tipo == IMAGE_REL_BASED_DIR64)
                    *reinterpret_cast<ULONG_PTR*>(p) += delta;
                else if (tipo == IMAGE_REL_BASED_HIGHLOW)
                    *reinterpret_cast<DWORD*>(p) += static_cast<DWORD>(delta);
            }
            bloque = reinterpret_cast<IMAGE_BASE_RELOCATION*>(reinterpret_cast<BYTE*>(bloque) + bloque->SizeOfBlock);
        }
    }

    // imports: se resuelven en el proceso local; vale porque el payload solo
    // importa DLLs de sistema que javaw ya tiene cargadas en las mismas bases.
    auto& imp = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imp.Size)
    {
        auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(imagen.data() + imp.VirtualAddress);
        for (; desc->Name; ++desc)
        {
            const char* modulo = reinterpret_cast<const char*>(imagen.data() + desc->Name);
            HMODULE h = LoadLibraryA(modulo);
            if (!h)
            {
                printf("[!] no pude cargar %s\n", modulo);
                limpiar();
                return false;
            }

            auto* iat = reinterpret_cast<IMAGE_THUNK_DATA64*>(imagen.data() + desc->FirstThunk);
            auto* int_ = desc->OriginalFirstThunk
                ? reinterpret_cast<IMAGE_THUNK_DATA64*>(imagen.data() + desc->OriginalFirstThunk)
                : iat;

            for (; int_->u1.AddressOfData; ++int_, ++iat)
            {
                FARPROC fn = nullptr;
                if (IMAGE_SNAP_BY_ORDINAL64(int_->u1.Ordinal))
                {
                    fn = GetProcAddress(h, reinterpret_cast<LPCSTR>(IMAGE_ORDINAL64(int_->u1.Ordinal)));
                }
                else
                {
                    auto* nombre = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(imagen.data() + int_->u1.AddressOfData);
                    fn = GetProcAddress(h, reinterpret_cast<LPCSTR>(nombre->Name));
                }
                if (!fn)
                {
                    printf("[!] import sin resolver en %s\n", modulo);
                    limpiar();
                    return false;
                }
                iat->u1.Function = reinterpret_cast<ULONG_PTR>(fn);
            }
        }
    }

    bool escrito = false;
    if (stomp)
    {
        // sólo se escriben las secciones: las cabeceras del anfitrión quedan
        // intactas a propósito para que el módulo siga pareciendo legítimo.
        sec = IMAGE_FIRST_SECTION(nt);
        escrito = true;
        for (WORD i = 0; escrito && i < nt->FileHeader.NumberOfSections; ++i, ++sec)
        {
            if (!sec->Misc.VirtualSize)
                continue;
            DWORD prot = 0;
            escrito = VirtualProtectEx(proc, static_cast<BYTE*>(remoto) + sec->VirtualAddress,
                                       sec->Misc.VirtualSize, PAGE_READWRITE, &prot) != FALSE &&
                       WriteProcessMemory(proc, static_cast<BYTE*>(remoto) + sec->VirtualAddress,
                                          imagen.data() + sec->VirtualAddress,
                                          sec->Misc.VirtualSize, nullptr) != FALSE;
        }
    }
    else
    {
        escrito = WriteProcessMemory(proc, remoto, imagen.data(), tam, nullptr) != FALSE;
    }
    if (!escrito)
    {
        printf("[!] WriteProcessMemory: %lu\n", GetLastError());
        limpiar();
        return false;
    }

    // protecciones por sección
    sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec)
    {
        if (!sec->Misc.VirtualSize)
            continue;
        VirtualProtectEx(proc, static_cast<BYTE*>(remoto) + sec->VirtualAddress,
                         sec->Misc.VirtualSize, ProteccionSeccion(sec->Characteristics), &viejo);
    }

    // stub: sub rsp,0x28; mov rcx,base; mov edx,1; xor r8d,r8d;
    //       mov rax,entry; call rax; add rsp,0x28; ret
    const ULONG_PTR baseRemoto  = reinterpret_cast<ULONG_PTR>(remoto);
    const ULONG_PTR entryRemoto = baseRemoto + nt->OptionalHeader.AddressOfEntryPoint;
    const DWORD razon = DLL_PROCESS_ATTACH;

    BYTE stub[48];
    size_t o = 0;
    stub[o++] = 0x48; stub[o++] = 0x83; stub[o++] = 0xEC; stub[o++] = 0x28;
    stub[o++] = 0x48; stub[o++] = 0xB9; memcpy(stub + o, &baseRemoto, 8); o += 8;
    stub[o++] = 0xBA; memcpy(stub + o, &razon, 4); o += 4;
    stub[o++] = 0x45; stub[o++] = 0x31; stub[o++] = 0xC0;
    stub[o++] = 0x48; stub[o++] = 0xB8; memcpy(stub + o, &entryRemoto, 8); o += 8;
    stub[o++] = 0xFF; stub[o++] = 0xD0;
    stub[o++] = 0x48; stub[o++] = 0x83; stub[o++] = 0xC4; stub[o++] = 0x28;
    stub[o++] = 0xC3;

    void* stubRemoto = VirtualAllocEx(proc, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (stubRemoto)
    {
        WriteProcessMemory(proc, stubRemoto, stub, o, nullptr);
        VirtualProtectEx(proc, stubRemoto, 0x1000, PAGE_EXECUTE_READ, &viejo);

        HANDLE hilo = CreateRemoteThread(proc, nullptr, 0,
                                         reinterpret_cast<LPTHREAD_START_ROUTINE>(stubRemoto),
                                         nullptr, 0, nullptr);
        if (hilo)
        {
            if (WaitForSingleObject(hilo, 15000) == WAIT_OBJECT_0)
                VirtualFreeEx(proc, stubRemoto, 0, MEM_RELEASE);
            else
                printf("[!] la entry no terminó; no libero el stub\n");
            CloseHandle(hilo);
        }
        else
        {
            printf("[!] CreateRemoteThread: %lu\n", GetLastError());
            VirtualFreeEx(proc, stubRemoto, 0, MEM_RELEASE);
        }
    }
    else
    {
        printf("[!] no pude reservar el stub: %lu\n", GetLastError());
    }

    // en modo normal las cabeceras se borran; en stomp se conservan las del anfitrión
    if (!stomp)
    {
        std::vector<BYTE> ceros(nt->OptionalHeader.SizeOfHeaders, 0);
        VirtualProtectEx(proc, remoto, ceros.size(), PAGE_READWRITE, &viejo);
        WriteProcessMemory(proc, remoto, ceros.data(), ceros.size(), nullptr);
        VirtualProtectEx(proc, remoto, ceros.size(), PAGE_READONLY, &viejo);
    }

    CloseHandle(proc);
    return true;
}

int main(int argc, char** argv)
{
    if (argc < 2)
    {
        printf("uso: %s <payload.dll> [--stomp <dll.cargada>] [--borrar]\n", argv[0]);
        return 1;
    }

    bool borrar = false;
    const wchar_t* stomp = nullptr;
    static wchar_t stompNombre[256];
    for (int i = 2; i < argc; ++i)
    {
        if (!strcmp(argv[i], "--borrar"))
            borrar = true;
        else if (!strcmp(argv[i], "--stomp") && i + 1 < argc)
        {
            MultiByteToWideChar(CP_UTF8, 0, argv[++i], -1, stompNombre, 256);
            stomp = stompNombre;
        }
    }

    std::vector<BYTE> datos;
    if (!LeerArchivo(argv[1], datos))
    {
        printf("[!] no pude leer %s (error %lu)\n", argv[1], GetLastError());
        return 1;
    }

    const DWORD pid = BuscarProceso(L"javaw.exe");
    if (!pid)
    {
        printf("[!] javaw.exe no está corriendo\n");
        return 1;
    }
    printf("[+] javaw.exe pid %lu\n", pid);

    if (!Inyectar(pid, datos, stomp))
        return 1;

    printf("[+] payload mapeado\n");
    if (borrar)
        DeleteFileA(argv[1]);
    return 0;
}
