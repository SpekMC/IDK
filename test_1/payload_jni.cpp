// payload_jni.cpp
// Windows x64 · MSVC:
//   cl /std:c++17 /EHsc /MT /LD payload_jni.cpp ^
//      /I "%JAVA_HOME%\include" /I "%JAVA_HOME%\include\win32"
//
// DLL pensada para mapearse dentro de javaw (manual map):
//   - se attacha a la JVM existente como daemon
//   - resuelve el classloader del juego desde la clase principal
//   - helpers de reflexión con nombres configurables por mappings
//   - sin nombres del juego en claro, sin red, sin archivos, sin objetos con nombre

#include <windows.h>
#include <jni.h>

// ── strings cifrados (XOR 0x5A en compilación) ─────────────────────────────

template <size_t N>
struct Cadena
{
    char v[N];
    constexpr Cadena(const char (&s)[N]) : v{}
    {
        for (size_t i = 0; i < N; ++i)
            v[i] = static_cast<char>(s[i] ^ 0x5A);
    }
    void abrir(char (&out)[N]) const
    {
        for (size_t i = 0; i < N; ++i)
            out[i] = static_cast<char>(v[i] ^ 0x5A);
    }
};
template <size_t N> Cadena(const char (&)[N]) -> Cadena<N>;

// ── configuración por versión ──────────────────────────────────────────────
// En runtime oficial los nombres están ofuscados: completar con las mappings
// de la versión objetivo (clase, método y firma desobfuscados).

static constexpr Cadena kClasePrincipal("net.minecraft.client.main.Main");
static constexpr Cadena kClaseMC("net.minecraft.client.Minecraft");
static constexpr Cadena kMetodoInstancia("getInstance");
static constexpr Cadena kFirmaInstancia("()Lnet/minecraft/client/Minecraft;");

// ── JVM ────────────────────────────────────────────────────────────────────

typedef jint(JNICALL* fnGetCreatedJavaVMs)(JavaVM**, jsize, jsize*);

static JavaVM* g_vm  = nullptr;
static JNIEnv* g_env = nullptr;

static bool AttachJVM()
{
    static constexpr Cadena kDll("jvm.dll");
    static constexpr Cadena kFn("JNI_GetCreatedJavaVMs");

    char dll[sizeof("jvm.dll")];
    char fn[sizeof("JNI_GetCreatedJavaVMs")];
    kDll.abrir(dll);
    kFn.abrir(fn);

    HMODULE jvm = GetModuleHandleA(dll);
    if (!jvm)
        return false;

    auto getVMs = reinterpret_cast<fnGetCreatedJavaVMs>(GetProcAddress(jvm, fn));
    if (!getVMs)
        return false;

    jsize n = 0;
    if (getVMs(&g_vm, 1, &n) != JNI_OK || n < 1)
        return false;

    jint r = g_vm->GetEnv(reinterpret_cast<void**>(&g_env), JNI_VERSION_1_8);
    if (r == JNI_EDETACHED)
        r = g_vm->AttachCurrentThreadAsDaemon(reinterpret_cast<void**>(&g_env), nullptr);
    return r == JNI_OK;
}

static jclass CargarCon(jobject loader, const char* nombre)
{
    jclass clCls = g_env->FindClass("java/lang/ClassLoader");
    jmethodID load = g_env->GetMethodID(clCls, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;");
    jstring s = g_env->NewStringUTF(nombre);
    jclass c = static_cast<jclass>(g_env->CallObjectMethod(loader, load, s));
    g_env->DeleteLocalRef(s);
    if (g_env->ExceptionCheck()) { g_env->ExceptionClear(); return nullptr; }
    return c;
}

static jclass BuscarClase(const char* nombre)
{
    // 1) classloader del hilo actual: funciona en lanzadores vanilla
    jclass thread = g_env->FindClass("java/lang/Thread");
    jmethodID cur = g_env->GetStaticMethodID(thread, "currentThread", "()Ljava/lang/Thread;");
    jobject hilo = g_env->CallStaticObjectMethod(thread, cur);
    jmethodID getCL = g_env->GetMethodID(g_env->GetObjectClass(hilo),
                                        "getContextClassLoader", "()Ljava/lang/ClassLoader;");
    jobject cl = g_env->CallObjectMethod(hilo, getCL);
    if (cl)
    {
        jclass c = CargarCon(cl, nombre);
        if (c)
            return c;
    }

    // 2) classloader del sistema
    jclass clCls = g_env->FindClass("java/lang/ClassLoader");
    jmethodID sys = g_env->GetStaticMethodID(clCls, "getSystemClassLoader", "()Ljava/lang/ClassLoader;");
    jobject scl = g_env->CallStaticObjectMethod(clCls, sys);
    return scl ? CargarCon(scl, nombre) : nullptr;
}

// ── hilo de trabajo ───────────────────────────────────────────────────────

static DWORD WINAPI Hilo(LPVOID)
{
    // no coincidir con el arranque de la JVM
    Sleep(4000);

    auto correr = []() -> DWORD
    {
        if (!AttachJVM())
            return 1;

        char principal[sizeof("net.minecraft.client.main.Main")];
        kClasePrincipal.abrir(principal);
        jclass main = BuscarClase(principal);
        if (!main)
            return 2;

        jclass classCls = g_env->FindClass("java/lang/Class");
        jmethodID getLoader = g_env->GetMethodID(classCls, "getClassLoader", "()Ljava/lang/ClassLoader;");
        jobject loader = g_env->CallObjectMethod(main, getLoader);
        if (!loader)
            return 3;

        char mcNombre[sizeof("net.minecraft.client.Minecraft")];
        kClaseMC.abrir(mcNombre);
        jclass mc = CargarCon(loader, mcNombre);
        if (!mc)
            return 4;

        char metodo[sizeof("getInstance")];
        char firma[sizeof("()Lnet/minecraft/client/Minecraft;")];
        kMetodoInstancia.abrir(metodo);
        kFirmaInstancia.abrir(firma);

        jmethodID inst = g_env->GetStaticMethodID(mc, metodo, firma);
        if (!inst)
        {
            g_env->ExceptionClear();
            return 5;
        }

        jobject minecraft = g_env->CallStaticObjectMethod(mc, inst);
        if (!minecraft)
            return 6;

        // acá va la lógica: GetFieldID(mc, nombreMapeado, firmaMapeada), etc.
        return 0;
    };

    const DWORD r = correr();
    if (g_vm && g_env)
        g_vm->DetachCurrentThread();
    return r;
}

// ── entrada ───────────────────────────────────────────────────────────────

static void RegistrarPdata(HMODULE h)
{
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(h);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(reinterpret_cast<BYTE*>(h) + dos->e_lfanew);
    auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (!dir.Size || !dir.VirtualAddress)
        return;

    // sin tabla registrada, la primera excepción dentro del payload no tiene unwind
    using fnAdd = BOOLEAN(NTAPI*)(PRUNTIME_FUNCTION, DWORD, DWORD64);
    auto fn = reinterpret_cast<fnAdd>(GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlAddFunctionTable"));
    if (fn)
        fn(reinterpret_cast<PRUNTIME_FUNCTION>(reinterpret_cast<BYTE*>(h) + dir.VirtualAddress),
           dir.Size / sizeof(RUNTIME_FUNCTION), static_cast<DWORD64>(reinterpret_cast<ULONG_PTR>(h)));
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD motivo, LPVOID)
{
    if (motivo == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(h);
        RegistrarPdata(h);
        HANDLE t = CreateThread(nullptr, 0, Hilo, nullptr, 0, nullptr);
        if (t)
            CloseHandle(t);
    }
    return TRUE;
}
