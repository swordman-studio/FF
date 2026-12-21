// ff_esp_single.cpp — v3.13 (atomic Cls commit + per-cycle local re-find + reduced GL hook footprint)
// Release build (logs off, symbols stripped):
//   aarch64-linux-android29-clang++ -shared -fPIC -std=c++17 -O2 \
//     -fvisibility=hidden -fvisibility-inlines-hidden \
//     -Wl,--strip-all -Wl,--exclude-libs,ALL -Wl,--gc-sections \
//     -llog -lEGL -lGLESv2 -DUSE_DOBBY ff_esp_single.cpp -o libffesp.so
// Debug build (with logs): add -DFF_ENABLE_LOGS

#include <jni.h>
#include <dlfcn.h>
#include <android/log.h>
#include <GLES2/gl2.h>
#include <EGL/egl.h>
#include <unistd.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cmath>
#include <cstdint>
#include <ctime>
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <mutex>
#include <string>
#include <vector>
#include <thread>
#include <chrono>
#include <random>

#ifndef FF_HIDDEN
#define FF_HIDDEN __attribute__((visibility("hidden")))
#endif

#ifndef FF_JNI_EXPORT
#define FF_JNI_EXPORT extern "C" __attribute__((visibility("default")))
#endif

#ifdef FF_ENABLE_LOGS
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  "ffesp", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "ffesp", __VA_ARGS__)
#else
#define LOGI(...) ((void)0)
#define LOGE(...) ((void)0)
#endif

// ============================================================
// 1. STRING OBFUSCATION & TIMING UTILITIES
// ============================================================
static constexpr uint8_t XK = 0x5A;
static constexpr size_t OBF_SLOT_BYTES = 1024;
static constexpr size_t OBF_RING_SLOTS = 16;

template<size_t N>
struct FF_HIDDEN Xs {
    char d[N];
    constexpr Xs(const char (&s)[N]) : d{} {
        for (size_t i = 0; i < N; i++) {
            d[i] = static_cast<char>(s[i] ^ XK);
        }
    }
};

template<size_t N>
FF_HIDDEN inline const char* decode_obf_literal(const Xs<N>& x) {
    struct Slot {
        char buf[OBF_SLOT_BYTES];
    };
    static thread_local Slot ring[OBF_RING_SLOTS];
    static thread_local size_t idx = 0;

    Slot& slot = ring[idx++ & (OBF_RING_SLOTS - 1)];
    size_t cap = (N < sizeof(slot.buf)) ? N : sizeof(slot.buf);
    for (size_t i = 0; i < cap; i++) {
        slot.buf[i] = static_cast<char>(x.d[i] ^ XK);
    }
    slot.buf[cap - 1] = '\0';
    return slot.buf;
}

#define OBF(s) (                                                              \
    []() -> const char* {                                                     \
        static constexpr Xs<sizeof(s)> enc(s);                                \
        return decode_obf_literal(enc);                                       \
    }()                                                                       \
)

FF_HIDDEN static inline bool IsPlausiblePtr(const void* p) {
    uintptr_t addr = reinterpret_cast<uintptr_t>(p);
    return addr >= 0x10000ULL && addr <= 0x00007FFFFFFFFFFFULL &&
           (addr & (alignof(void*) - 1U)) == 0U;
}

FF_HIDDEN static uint32_t seed_rng() {
    uint32_t s = static_cast<uint32_t>(::time(nullptr)) ^ static_cast<uint32_t>(::getpid() * 2654435761u);
    std::random_device rd;
    if (rd.entropy() > 0.0) s ^= rd();
    return s;
}

FF_HIDDEN static std::mt19937 g_rng(seed_rng());
FF_HIDDEN static std::mutex g_rng_mtx;

FF_HIDDEN static std::mutex g_life_mtx;
FF_HIDDEN static std::mutex g_cv_mtx;
FF_HIDDEN static std::condition_variable g_cv;
FF_HIDDEN static std::atomic<bool> g_running{false};
FF_HIDDEN static std::atomic<bool> g_abortInit{false};

FF_HIDDEN static inline int rand_range(int a, int b) {
    if (b < a) b = a;
    std::lock_guard<std::mutex> lk(g_rng_mtx);
    std::uniform_int_distribution<int> d(a, b);
    return d(g_rng);
}

FF_HIDDEN static void sleep_interruptible_ms(int ms) {
    if (ms <= 0) return;
    std::unique_lock<std::mutex> lk(g_cv_mtx);
    g_cv.wait_for(lk, std::chrono::milliseconds(ms), []() {
        return !g_running.load(std::memory_order_relaxed) ||
               g_abortInit.load(std::memory_order_relaxed);
    });
}

FF_HIDDEN static inline void rsleep(int a, int b) {
    sleep_interruptible_ms(rand_range(a, b));
}

FF_HIDDEN static inline int jitter(int base, int spread) {
    return base + rand_range(-spread, spread);
}

FF_HIDDEN static bool proc_has_once(const char* needle) {
    if (!needle || !*needle) return false;
    FILE* f = std::fopen(OBF("/proc/self/maps"), OBF("r"));
    if (!f) return false;
    char line[512];
    bool hit = false;
    while (std::fgets(line, sizeof(line), f)) {
        if (std::strstr(line, needle)) {
            hit = true;
            break;
        }
    }
    std::fclose(f);
    return hit;
}

FF_HIDDEN static std::atomic<bool> g_hasTracer{false};
FF_HIDDEN static std::atomic<bool> g_tracerChecked{false};

FF_HIDDEN static bool is_debugged_cached() {
    if (!g_tracerChecked.load(std::memory_order_acquire)) {
        bool found = false;
        FILE* f = std::fopen(OBF("/proc/self/status"), OBF("r"));
        if (f) {
            char line[256];
            while (std::fgets(line, sizeof(line), f)) {
                if (std::strncmp(line, OBF("TracerPid:"), 10) == 0) {
                    int pid = std::atoi(line + 10);
                    if (pid != 0) found = true;
                    break;
                }
            }
            std::fclose(f);
        }
        if (!found) {
            found = proc_has_once(OBF("frida-agent")) ||
                    proc_has_once(OBF("xposed")) ||
                    proc_has_once(OBF("substrate"));
        }
        g_hasTracer.store(found, std::memory_order_relaxed);
        g_tracerChecked.store(true, std::memory_order_release);
    }
    return g_hasTracer.load(std::memory_order_relaxed);
}

// ============================================================
// 2. IL2CPP RUNTIME & BUILD-SPECIFIC PROVIDER HOOKS
// ============================================================
namespace il2 {
    typedef void* (*domain_get_t)();
    typedef void** (*domain_get_assemblies_t)(void*, size_t*);
    typedef void* (*assembly_get_image_t)(void*);
    typedef const char* (*image_get_name_t)(void*);
    typedef void* (*class_from_name_t)(void*, const char*, const char*);
    typedef void* (*class_get_method_t)(void*, const char*, int);
    typedef void* (*class_get_property_t)(void*, const char*);
    typedef void* (*property_get_getter_t)(void*);
    typedef void* (*runtime_invoke_t)(void*, void*, void**, void**);
    typedef void* (*resolve_icall_t)(const char*);
    typedef void* (*object_unbox_t)(void*);
    typedef size_t (*array_length_t)(void*);
    typedef void* (*thread_attach_t)(void*);
    typedef void (*thread_detach_t)(void*);

    typedef void* (*custom_find_objects_t)(void* klass);
    typedef size_t (*player_list_provider_t)(void** outPtrs, size_t maxOut);
    typedef bool (*custom_resolver_t)(void* domain, void** assemblies, size_t assemblyCount);

    FF_HIDDEN inline domain_get_t            domain_get = nullptr;
    FF_HIDDEN inline domain_get_assemblies_t domain_get_assemblies = nullptr;
    FF_HIDDEN inline assembly_get_image_t    assembly_get_image = nullptr;
    FF_HIDDEN inline image_get_name_t        image_get_name = nullptr;
    FF_HIDDEN inline class_from_name_t       class_from_name = nullptr;
    FF_HIDDEN inline class_get_method_t      class_get_method = nullptr;
    FF_HIDDEN inline class_get_property_t    class_get_property = nullptr;
    FF_HIDDEN inline property_get_getter_t   property_get_getter = nullptr;
    FF_HIDDEN inline runtime_invoke_t        runtime_invoke = nullptr;
    FF_HIDDEN inline resolve_icall_t         resolve_icall = nullptr;
    FF_HIDDEN inline object_unbox_t          object_unbox = nullptr;
    FF_HIDDEN inline array_length_t          array_length = nullptr;
    FF_HIDDEN inline thread_attach_t         thread_attach = nullptr;
    FF_HIDDEN inline thread_detach_t         thread_detach = nullptr;

    FF_HIDDEN inline custom_find_objects_t   custom_find_objects = nullptr;
    FF_HIDDEN inline player_list_provider_t player_list_provider = nullptr;
    FF_HIDDEN inline custom_resolver_t       custom_resolver = nullptr;

    FF_HIDDEN static uintptr_t FindLibBaseOnce(const char* libName) {
        if (!libName || !*libName) return 0;
        FILE* f = std::fopen(OBF("/proc/self/maps"), OBF("r"));
        if (!f) return 0;
        char line[512];
        uintptr_t base = 0;
        while (std::fgets(line, sizeof(line), f)) {
            if (std::strstr(line, libName)) {
                unsigned long long s = 0;
                if (std::sscanf(line, "%llx-", &s) == 1 && s != 0) {
                    base = static_cast<uintptr_t>(s);
                    break;
                }
            }
        }
        std::fclose(f);
        return base;
    }

    FF_HIDDEN static void SetCustomFindObjects(custom_find_objects_t fn) {
        custom_find_objects = fn;
    }

    FF_HIDDEN static bool SetCustomFindObjectsFromRva(uintptr_t rva) {
        if (rva == 0) return false;
        uintptr_t base = FindLibBaseOnce(OBF("libil2cpp.so"));
        if (base == 0) return false;
        void* addr = reinterpret_cast<void*>(base + rva);
        if (!IsPlausiblePtr(addr)) return false;
        custom_find_objects = reinterpret_cast<custom_find_objects_t>(addr);
        return true;
    }

    FF_HIDDEN static void SetPlayerListProvider(player_list_provider_t fn) {
        player_list_provider = fn;
    }

    FF_HIDDEN static void SetCustomResolver(custom_resolver_t fn) {
        custom_resolver = fn;
    }

    template<typename Fn>
    FF_HIDDEN static Fn LookupSym(void* libHandle, const char* symName) {
        if (!libHandle || !symName || !*symName) return nullptr;
        void* p = dlsym(libHandle, symName);
        if (!p) {
            LOGE(OBF("dlsym miss: %s"), symName);
            return nullptr;
        }
        return reinterpret_cast<Fn>(p);
    }

    FF_HIDDEN static bool HasCoreSymbols() {
        return domain_get && domain_get_assemblies && assembly_get_image
            && class_from_name && runtime_invoke;
    }

    FF_HIDDEN static bool Resolve() {
        if (HasCoreSymbols()) {
            return true;
        }
        void* h = dlopen(OBF("libil2cpp.so"), RTLD_NOW | RTLD_GLOBAL);
        if (!h) {
            LOGE(OBF("dlopen libil2cpp.so failed"));
            return HasCoreSymbols();
        }

        if (!domain_get)            domain_get            = LookupSym<domain_get_t>(h, OBF("il2cpp_domain_get"));
        if (!domain_get_assemblies) domain_get_assemblies = LookupSym<domain_get_assemblies_t>(h, OBF("il2cpp_domain_get_assemblies"));
        if (!assembly_get_image)    assembly_get_image    = LookupSym<assembly_get_image_t>(h, OBF("il2cpp_assembly_get_image"));
        if (!image_get_name)        image_get_name        = LookupSym<image_get_name_t>(h, OBF("il2cpp_image_get_name"));
        if (!class_from_name)       class_from_name       = LookupSym<class_from_name_t>(h, OBF("il2cpp_class_from_name"));
        if (!class_get_method)      class_get_method      = LookupSym<class_get_method_t>(h, OBF("il2cpp_class_get_method_from_name"));
        if (!class_get_property)    class_get_property    = LookupSym<class_get_property_t>(h, OBF("il2cpp_class_get_property_from_name"));
        if (!property_get_getter)   property_get_getter   = LookupSym<property_get_getter_t>(h, OBF("il2cpp_property_get_get_method"));
        if (!runtime_invoke)        runtime_invoke        = LookupSym<runtime_invoke_t>(h, OBF("il2cpp_runtime_invoke"));
        if (!resolve_icall)         resolve_icall         = LookupSym<resolve_icall_t>(h, OBF("il2cpp_resolve_icall"));
        if (!object_unbox)          object_unbox          = LookupSym<object_unbox_t>(h, OBF("il2cpp_object_unbox"));
        if (!array_length)          array_length          = LookupSym<array_length_t>(h, OBF("il2cpp_array_length"));
        if (!thread_attach)         thread_attach         = LookupSym<thread_attach_t>(h, OBF("il2cpp_thread_attach"));
        if (!thread_detach)         thread_detach         = LookupSym<thread_detach_t>(h, OBF("il2cpp_thread_detach"));

        if (!HasCoreSymbols()) {
            LOGE(OBF("il2cpp core symbols incomplete"));
            return false;
        }
        return true;
    }

    struct FF_HIDDEN ScopedThreadAttach {
        void* handle = nullptr;
        bool attached = false;
        ScopedThreadAttach() {
            void* dom = domain_get ? domain_get() : nullptr;
            if (dom && thread_attach) {
                handle = thread_attach(dom);
                attached = (handle != nullptr);
            }
        }
        ~ScopedThreadAttach() {
            if (attached && handle && thread_detach) {
                thread_detach(handle);
            }
        }
        ScopedThreadAttach(const ScopedThreadAttach&) = delete;
        ScopedThreadAttach& operator=(const ScopedThreadAttach&) = delete;
    };
}

// ============================================================
// 3. STATE, BUILD OVERRIDES & CONFIG
// ============================================================
struct FF_HIDDEN Vec3 { float x, y, z; };
struct FF_HIDDEN Snap { float x, y, w, h; };

FF_HIDDEN static std::atomic<int> g_screenW{0};
FF_HIDDEN static std::atomic<int> g_screenH{0};
FF_HIDDEN static std::atomic<uintptr_t> g_activeSurface{0};
FF_HIDDEN static std::atomic<bool> g_hasActiveSurface{false};

struct FF_HIDDEN BuildOverride {
    std::string playerNs;
    std::string playerClass;
    std::string hpPropOrMethod;
    std::string localPropOrMethod;
    std::string teamProp;
    std::string headMethod;
    std::string hipMethod;
    std::string findIcall;
};

FF_HIDDEN static std::mutex g_build_mtx;
FF_HIDDEN static BuildOverride g_buildCfg;
FF_HIDDEN static std::vector<void*> g_injectedPlayers;

struct FF_HIDDEN Cfg {
    float max_distance   = 400.f;
    float box_thickness  = 2.f;
    float width_ratio    = 0.5f;
    float color_r = 1.f, color_g = 0.2f, color_b = 0.2f, color_a = 1.f;
    bool  enable_esp     = true;
    bool  pause_on_debug = true;
    int   scan_ms        = 150;
    int   render_stride  = 1;
};

FF_HIDDEN static Cfg g_cfg;
FF_HIDDEN static std::mutex g_cfg_mtx;

FF_HIDDEN static std::mutex g_snaps_mtx;
FF_HIDDEN static std::vector<Snap> g_snaps;

struct FF_HIDDEN Cls {
    void* player        = nullptr;
    void* camera        = nullptr;
    void* transform     = nullptr;
    void* component     = nullptr;

    void* g_CurHP       = nullptr;
    void* g_IsLocal     = nullptr;
    void* g_TeamId      = nullptr;
    void* g_CamMain     = nullptr;

    void* m_GetHead     = nullptr;
    void* m_GetHip      = nullptr;
    void* m_W2S         = nullptr;
    void* m_GetPos      = nullptr;
    void* m_GetTf       = nullptr;
};

FF_HIDDEN static Cls g_cls;
FF_HIDDEN static std::atomic<bool> g_resolved{false};

// ============================================================
// 4. ATOMIC-COMMIT RESOLVE
// ============================================================
FF_HIDDEN static void* FindImageByName(void** asms, size_t count, const char* targetName) {
    if (!asms || count == 0 || !targetName || !il2::image_get_name) return nullptr;
    for (size_t i = 0; i < count; i++) {
        if (!asms[i]) continue;
        void* im = il2::assembly_get_image(asms[i]);
        if (!im) continue;
        const char* name = il2::image_get_name(im);
        if (name && std::strcmp(name, targetName) == 0) return im;
    }
    return nullptr;
}

FF_HIDDEN static void* ResolveMethodCandidates(void* klass, const char* const* names, size_t count, int argc) {
    if (!klass || !names || !il2::class_get_method) return nullptr;
    for (size_t i = 0; i < count; i++) {
        if (!names[i] || !*names[i]) continue;
        void* m = il2::class_get_method(klass, names[i], argc);
        if (m) return m;
    }
    return nullptr;
}

FF_HIDDEN static void* ResolveGetterCandidates(void* klass, const char* const* names, size_t count) {
    if (!klass || !names || !il2::class_get_property || !il2::property_get_getter) return nullptr;
    for (size_t i = 0; i < count; i++) {
        if (!names[i] || !*names[i]) continue;
        void* prop = il2::class_get_property(klass, names[i]);
        if (!prop) continue;
        void* getter = il2::property_get_getter(prop);
        if (getter) return getter;
    }
    return nullptr;
}

// Caller must hold g_life_mtx
FF_HIDDEN static bool ResolveClassesLocked() {
    if (!il2::Resolve()) return false;
    void* dom = il2::domain_get();
    if (!dom) return false;

    size_t n = 0;
    void** asms = il2::domain_get_assemblies(dom, &n);
    if (!asms || n == 0) return false;

    Cls nextCls{};

    if (il2::custom_resolver && il2::custom_resolver(dom, asms, n)) {
        nextCls = g_cls;
        bool customOk = (nextCls.camera && nextCls.transform && nextCls.m_W2S && nextCls.m_GetPos &&
                         (nextCls.player || il2::player_list_provider));
        g_cls = nextCls;
        g_resolved.store(customOk, std::memory_order_release);
        if (customOk) return true;
    }

    void* coreImg = FindImageByName(asms, n, OBF("UnityEngine.CoreModule.dll"));
    if (!coreImg) {
        for (size_t i = 0; i < n && (!nextCls.camera || !nextCls.transform || !nextCls.component); i++) {
            if (!asms[i]) continue;
            void* im = il2::assembly_get_image(asms[i]);
            if (!im) continue;
            if (!nextCls.camera)    nextCls.camera    = il2::class_from_name(im, OBF("UnityEngine"), OBF("Camera"));
            if (!nextCls.transform) nextCls.transform = il2::class_from_name(im, OBF("UnityEngine"), OBF("Transform"));
            if (!nextCls.component) nextCls.component = il2::class_from_name(im, OBF("UnityEngine"), OBF("Component"));
        }
    } else {
        nextCls.camera    = il2::class_from_name(coreImg, OBF("UnityEngine"), OBF("Camera"));
        nextCls.transform = il2::class_from_name(coreImg, OBF("UnityEngine"), OBF("Transform"));
        nextCls.component = il2::class_from_name(coreImg, OBF("UnityEngine"), OBF("Component"));
    }

    std::string ovNs, ovClass, ovHp, ovLocal, ovTeam, ovHead, ovHip;
    {
        std::lock_guard<std::mutex> lk(g_build_mtx);
        ovNs    = g_buildCfg.playerNs;
        ovClass = g_buildCfg.playerClass;
        ovHp    = g_buildCfg.hpPropOrMethod;
        ovLocal = g_buildCfg.localPropOrMethod;
        ovTeam  = g_buildCfg.teamProp;
        ovHead  = g_buildCfg.headMethod;
        ovHip   = g_buildCfg.hipMethod;
    }

    if (!ovClass.empty() && !nextCls.player) {
        for (size_t i = 0; i < n && !nextCls.player; i++) {
            if (!asms[i]) continue;
            void* im = il2::assembly_get_image(asms[i]);
            if (!im) continue;
            nextCls.player = il2::class_from_name(im, ovNs.c_str(), ovClass.c_str());
        }
    }

    const char* const playerNamespaces[] = {
        OBF("COW.GamePlay"), OBF("COW"), OBF("GamePlay"), OBF("")
    };
    const char* const playerNames[] = {
        OBF("Player"), OBF("COW.GamePlay.Player"), OBF("PlayerPawn"), OBF("Character")
    };

    for (size_t i = 0; i < n && !nextCls.player; i++) {
        if (!asms[i]) continue;
        void* im = il2::assembly_get_image(asms[i]);
        if (!im) continue;
        for (const char* ns : playerNamespaces) {
            for (const char* cn : playerNames) {
                void* p = il2::class_from_name(im, ns, cn);
                if (p) {
                    nextCls.player = p;
                    break;
                }
            }
            if (nextCls.player) break;
        }
    }

    if (nextCls.player) {
        const char* hpCand[7] = {
            ovHp.empty() ? nullptr : ovHp.c_str(),
            OBF("CurHP"), OBF("curHP"), OBF("HP"), OBF("Health"), OBF("CurrentHP"), OBF("m_CurHP")
        };
        const char* localCand[5] = {
            ovLocal.empty() ? nullptr : ovLocal.c_str(),
            OBF("IsLocalPlayer"), OBF("isLocalPlayer"), OBF("IsMainPlayer"), OBF("IsMine")
        };
        const char* teamCand[6] = {
            ovTeam.empty() ? nullptr : ovTeam.c_str(),
            OBF("teamId"), OBF("team"), OBF("TeamID"), OBF("TeamIndex"), OBF("m_TeamId")
        };

        nextCls.g_CurHP   = ResolveGetterCandidates(nextCls.player, hpCand, 7);
        nextCls.g_IsLocal = ResolveGetterCandidates(nextCls.player, localCand, 5);
        nextCls.g_TeamId  = ResolveGetterCandidates(nextCls.player, teamCand, 6);

        if (!nextCls.g_CurHP) {
            const char* hpMCand[4] = {
                ovHp.empty() ? nullptr : ovHp.c_str(),
                OBF("GetCurHP"), OBF("get_CurHP"), OBF("GetHP")
            };
            nextCls.g_CurHP = ResolveMethodCandidates(nextCls.player, hpMCand, 4, 0);
        }
        if (!nextCls.g_IsLocal) {
            const char* localMCand[3] = {
                ovLocal.empty() ? nullptr : ovLocal.c_str(),
                OBF("GetIsLocalPlayer"), OBF("isLocalPlayer")
            };
            nextCls.g_IsLocal = ResolveMethodCandidates(nextCls.player, localMCand, 3, 0);
        }

        const char* headCand[4] = {
            ovHead.empty() ? nullptr : ovHead.c_str(),
            OBF("GetHeadTF"), OBF("GetHeadTransform"), OBF("get_HeadTF")
        };
        const char* hipCand[4] = {
            ovHip.empty() ? nullptr : ovHip.c_str(),
            OBF("GetHipTF"), OBF("GetHipTransform"), OBF("GetFootTF")
        };
        const char* const tfMethods[] = { OBF("get_transform") };

        nextCls.m_GetHead = ResolveMethodCandidates(nextCls.player, headCand, 4, 0);
        nextCls.m_GetHip  = ResolveMethodCandidates(nextCls.player, hipCand, 4, 0);
        nextCls.m_GetTf   = ResolveMethodCandidates(nextCls.component ? nextCls.component : nextCls.player, tfMethods, 1, 0);
        if (!nextCls.m_GetTf) {
            nextCls.m_GetTf = ResolveMethodCandidates(nextCls.player, tfMethods, 1, 0);
        }
    }

    if (nextCls.camera) {
        const char* const w2sMethods[]   = { OBF("WorldToScreenPoint") };
        const char* const camMainNames[] = { OBF("main"), OBF("current") };
        nextCls.m_W2S     = ResolveMethodCandidates(nextCls.camera, w2sMethods, 1, 1);
        nextCls.g_CamMain = ResolveGetterCandidates(nextCls.camera, camMainNames, 2);
    }

    if (nextCls.transform) {
        const char* const posMethods[] = { OBF("get_position"), OBF("GetPosition") };
        nextCls.m_GetPos = ResolveMethodCandidates(nextCls.transform, posMethods, 2, 0);
    }

    bool hasPlayerSource = (nextCls.player != nullptr) || (il2::player_list_provider != nullptr);
    bool ok = (hasPlayerSource && nextCls.camera && nextCls.transform && nextCls.m_W2S && nextCls.m_GetPos);
    if (ok) {
        g_cls = nextCls;
    }
    g_resolved.store(ok, std::memory_order_release);
    LOGI(OBF("v3.13 resolve ok=%d player=%p provider=%d"), ok ? 1 : 0, nextCls.player, il2::player_list_provider ? 1 : 0);
    return ok;
}

// ============================================================
// 5. SAFE INVOKE & UNBOX (C++ RAII + TRY/CATCH)
// ============================================================
FF_HIDDEN static inline bool IsFiniteFloat(float v) {
    return std::isfinite(v) != 0;
}

FF_HIDDEN static inline bool IsValidVec3(const Vec3& v) {
    return IsFiniteFloat(v.x) && IsFiniteFloat(v.y) && IsFiniteFloat(v.z) &&
           std::fabs(v.x) < 1e6f && std::fabs(v.y) < 1e6f && std::fabs(v.z) < 1e6f;
}

FF_HIDDEN static inline void* unbox_ptr(void* obj) {
    if (!IsPlausiblePtr(obj)) return nullptr;
    if (il2::object_unbox) {
        void* u = il2::object_unbox(obj);
        return IsPlausiblePtr(u) ? u : nullptr;
    }
    void* fallback = reinterpret_cast<char*>(obj) + 0x10;
    return IsPlausiblePtr(fallback) ? fallback : nullptr;
}

FF_HIDDEN static bool InvokeBool(void* m, void* o) {
    if (!IsPlausiblePtr(m) || !IsPlausiblePtr(o) || !il2::runtime_invoke) return false;
    try {
        void* exc = nullptr;
        void* r = il2::runtime_invoke(m, o, nullptr, &exc);
        if (exc || !IsPlausiblePtr(r)) return false;
        void* p = unbox_ptr(r);
        return IsPlausiblePtr(p) && (*reinterpret_cast<const uint8_t*>(p) != 0);
    } catch (...) {
        return false;
    }
}

FF_HIDDEN static float InvokeFloat(void* m, void* o, bool* ok = nullptr) {
    if (ok) *ok = false;
    if (!IsPlausiblePtr(m) || !IsPlausiblePtr(o) || !il2::runtime_invoke) return 0.f;
    try {
        void* exc = nullptr;
        void* r = il2::runtime_invoke(m, o, nullptr, &exc);
        if (exc || !IsPlausiblePtr(r)) return 0.f;
        void* p = unbox_ptr(r);
        if (!IsPlausiblePtr(p)) return 0.f;
        float val = *reinterpret_cast<const float*>(p);
        if (!IsFiniteFloat(val)) return 0.f;
        if (ok) *ok = true;
        return val;
    } catch (...) {
        return 0.f;
    }
}

FF_HIDDEN static int32_t InvokeInt(void* m, void* o, bool* ok = nullptr) {
    if (ok) *ok = false;
    if (!IsPlausiblePtr(m) || !IsPlausiblePtr(o) || !il2::runtime_invoke) return 0;
    try {
        void* exc = nullptr;
        void* r = il2::runtime_invoke(m, o, nullptr, &exc);
        if (exc || !IsPlausiblePtr(r)) return 0;
        void* p = unbox_ptr(r);
        if (!IsPlausiblePtr(p)) return 0;
        if (ok) *ok = true;
        return *reinterpret_cast<const int32_t*>(p);
    } catch (...) {
        return 0;
    }
}

FF_HIDDEN static void* InvokeObj(void* m, void* o) {
    if (!IsPlausiblePtr(m) || !IsPlausiblePtr(o) || !il2::runtime_invoke) return nullptr;
    try {
        void* exc = nullptr;
        void* r = il2::runtime_invoke(m, o, nullptr, &exc);
        return (!exc && IsPlausiblePtr(r)) ? r : nullptr;
    } catch (...) {
        return nullptr;
    }
}

FF_HIDDEN static Vec3 GetPos(void* t, void* getPosMethod) {
    if (!IsPlausiblePtr(t) || !IsPlausiblePtr(getPosMethod) || !il2::runtime_invoke) {
        return {0.f, 0.f, 0.f};
    }
    try {
        void* exc = nullptr;
        void* r = il2::runtime_invoke(getPosMethod, t, nullptr, &exc);
        if (exc || !IsPlausiblePtr(r)) return {0.f, 0.f, 0.f};
        void* p = unbox_ptr(r);
        if (!IsPlausiblePtr(p)) return {0.f, 0.f, 0.f};
        Vec3 out = *reinterpret_cast<const Vec3*>(p);
        return IsValidVec3(out) ? out : Vec3{0.f, 0.f, 0.f};
    } catch (...) {
        return {0.f, 0.f, 0.f};
    }
}

FF_HIDDEN static Vec3 W2S(void* c, Vec3 w, void* w2sMethod) {
    if (!IsPlausiblePtr(c) || !IsPlausiblePtr(w2sMethod) || !il2::runtime_invoke || !IsValidVec3(w)) {
        return {0.f, 0.f, 0.f};
    }
    try {
        void* exc = nullptr;
        void* args[1] = { &w };
        void* r = il2::runtime_invoke(w2sMethod, c, args, &exc);
        if (exc || !IsPlausiblePtr(r)) return {0.f, 0.f, 0.f};
        void* p = unbox_ptr(r);
        if (!IsPlausiblePtr(p)) return {0.f, 0.f, 0.f};
        Vec3 out = *reinterpret_cast<const Vec3*>(p);
        return IsValidVec3(out) ? out : Vec3{0.f, 0.f, 0.f};
    } catch (...) {
        return {0.f, 0.f, 0.f};
    }
}

FF_HIDDEN static void* GetCamMain(void* camMainGetter) {
    if (!IsPlausiblePtr(camMainGetter) || !il2::runtime_invoke) return nullptr;
    try {
        void* exc = nullptr;
        void* r = il2::runtime_invoke(camMainGetter, nullptr, nullptr, &exc);
        return (!exc && IsPlausiblePtr(r)) ? r : nullptr;
    } catch (...) {
        return nullptr;
    }
}

// ============================================================
// 6. FAST SNAPSHOT COLLECTION & SCREEN BOX PROJECTION
// ============================================================
typedef void* (*FindObjects_t)(void*);
FF_HIDDEN static FindObjects_t g_FindObjects = nullptr;
FF_HIDDEN static bool g_icallSearched = false;

FF_HIDDEN static size_t CollectPlayerCandidates(std::vector<void*>& outPlayers, void* playerClass) {
    outPlayers.clear();
    static constexpr size_t kMaxPlayers = 256;

    if (il2::player_list_provider) {
        void* buf[kMaxPlayers];
        try {
            size_t cnt = il2::player_list_provider(buf, kMaxPlayers);
            size_t n = std::min(cnt, kMaxPlayers);
            for (size_t i = 0; i < n; i++) {
                if (IsPlausiblePtr(buf[i])) outPlayers.push_back(buf[i]);
            }
            return outPlayers.size();
        } catch (...) {
            outPlayers.clear();
            return 0;
        }
    }

    {
        std::lock_guard<std::mutex> lk(g_build_mtx);
        if (!g_injectedPlayers.empty()) {
            outPlayers.reserve(std::min(g_injectedPlayers.size(), kMaxPlayers));
            for (size_t i = 0; i < g_injectedPlayers.size() && outPlayers.size() < kMaxPlayers; i++) {
                void* p = g_injectedPlayers[i];
                if (IsPlausiblePtr(p)) outPlayers.push_back(p);
            }
            return outPlayers.size();
        }
    }

    if (!IsPlausiblePtr(playerClass)) return 0;

    void* arr = nullptr;
    if (il2::custom_find_objects) {
        try {
            arr = il2::custom_find_objects(playerClass);
        } catch (...) {
            return 0;
        }
    } else {
        if (!g_icallSearched && il2::resolve_icall) {
            g_icallSearched = true;
            std::string ovIcall;
            {
                std::lock_guard<std::mutex> lk(g_build_mtx);
                ovIcall = g_buildCfg.findIcall;
            }
            const char* icalls[3] = {
                ovIcall.empty() ? nullptr : ovIcall.c_str(),
                OBF("UnityEngine.Object::FindObjectsOfType(System.Type)"),
                OBF("UnityEngine.Object::FindObjectsOfTypeAll(System.Type)")
            };
            for (const char* sig : icalls) {
                if (!sig || !*sig) continue;
                void* fn = il2::resolve_icall(sig);
                if (IsPlausiblePtr(fn)) {
                    g_FindObjects = reinterpret_cast<FindObjects_t>(fn);
                    break;
                }
            }
        }
        if (g_FindObjects) {
            try {
                arr = g_FindObjects(playerClass);
            } catch (...) {
                return 0;
            }
        }
    }

    if (!IsPlausiblePtr(arr)) return 0;

    // Copy array items immediately into local vector to minimize GC race window
    try {
        int32_t len = 0;
        if (il2::array_length) {
            size_t l = il2::array_length(arr);
            len = (l > kMaxPlayers) ? static_cast<int32_t>(kMaxPlayers) : static_cast<int32_t>(l);
        } else {
            len = *reinterpret_cast<const int32_t*>(reinterpret_cast<const char*>(arr) + 0x18);
            if (len < 0) len = 0;
            if (len > static_cast<int32_t>(kMaxPlayers)) len = static_cast<int32_t>(kMaxPlayers);
        }
        if (len <= 0) return 0;

        void** items = reinterpret_cast<void**>(reinterpret_cast<char*>(arr) + 0x20);
        if (!IsPlausiblePtr(items)) return 0;

        outPlayers.reserve(static_cast<size_t>(len));
        for (int32_t i = 0; i < len; i++) {
            void* p = items[i];
            if (IsPlausiblePtr(p)) outPlayers.push_back(p);
        }
    } catch (...) {
        outPlayers.clear();
    }
    return outPlayers.size();
}

FF_HIDDEN static void* FindFreshLocalPlayer(const std::vector<void*>& players, void* isLocalGetter) {
    if (players.empty() || !isLocalGetter) return nullptr;
    for (void* o : players) {
        if (IsPlausiblePtr(o) && InvokeBool(isLocalGetter, o)) return o;
    }
    return nullptr;
}

FF_HIDDEN static bool ProjectFeetHeadToBox(void* cam, Vec3 wFeet, Vec3 wHead, int sw, int sh, float widthRatio, void* w2sMethod, Snap& out) {
    Vec3 sF = W2S(cam, wFeet, w2sMethod);
    Vec3 sH = W2S(cam, wHead, w2sMethod);
    if (sF.z <= 0.05f || sH.z <= 0.05f) return false;

    float fsw = static_cast<float>(sw);
    float fsh = static_cast<float>(sh);

    if (std::fabs(sF.x) > fsw * 2.5f || std::fabs(sH.x) > fsw * 2.5f) return false;
    if (std::fabs(sF.y) > fsh * 2.5f || std::fabs(sH.y) > fsh * 2.5f) return false;

    float h = std::fabs(sH.y - sF.y);
    float w = h * widthRatio;
    if (h < 2.f || w < 2.f || h > fsh * 2.f || w > fsw * 2.f) return false;

    float topY = fsh - std::max(sF.y, sH.y);
    float botY = topY + h;
    float leftX = sF.x - w * 0.5f;
    float rightX = leftX + w;

    float clampedLeft = std::max(0.f, std::min(leftX, fsw));
    float clampedTop  = std::max(0.f, std::min(topY, fsh));
    float clampedRight  = std::max(0.f, std::min(rightX, fsw));
    float clampedBottom = std::max(0.f, std::min(botY, fsh));

    float cw = clampedRight - clampedLeft;
    float ch = clampedBottom - clampedTop;
    if (cw < 2.f || ch < 2.f) return false;

    out.x = clampedLeft;
    out.y = clampedTop;
    out.w = cw;
    out.h = ch;
    return true;
}

// ============================================================
// 7. MINIMAL HOOK FOOTPRINT + STATE-SAFE DEPTH TOGGLE (GLES2)
// ============================================================
FF_HIDDEN static std::mutex g_prog_mtx;
FF_HIDDEN static std::vector<GLuint> g_targetPrograms;
FF_HIDDEN static std::atomic<bool>   g_depthToggleOn{false};
FF_HIDDEN static std::atomic<GLuint> g_curProgram{0};
FF_HIDDEN static std::atomic<bool>   g_swapHooked{false};
FF_HIDDEN static std::atomic<bool>   g_hookWarnLogged{false};

typedef void (*glUseProgram_t)(GLuint);
typedef void (*glDrawElements_t)(GLenum, GLsizei, GLenum, const void*);
typedef void (*glDrawArrays_t)(GLenum, GLint, GLsizei);

FF_HIDDEN static glUseProgram_t   g_origUseProgram   = nullptr;
FF_HIDDEN static glDrawElements_t g_origDrawElements = nullptr;
FF_HIDDEN static glDrawArrays_t   g_origDrawArrays   = nullptr;

FF_HIDDEN static bool IsTargetProgram(GLuint prog) {
    if (prog == 0) return false;
    std::lock_guard<std::mutex> lk(g_prog_mtx);
    return std::find(g_targetPrograms.begin(), g_targetPrograms.end(), prog) != g_targetPrograms.end();
}

FF_HIDDEN static GLuint GetEffectiveProgram() {
    GLuint cached = g_curProgram.load(std::memory_order_relaxed);
    if (cached != 0) {
        return cached;
    }
    GLint queried = 0;
    glGetIntegerv(GL_CURRENT_PROGRAM, &queried);
    GLuint active = (queried > 0) ? static_cast<GLuint>(queried) : 0u;
    g_curProgram.store(active, std::memory_order_relaxed);
    return active;
}

#ifdef USE_DOBBY
#include <dobby.h>

FF_HIDDEN static void my_glUseProgram(GLuint program) {
    g_curProgram.store(program, std::memory_order_relaxed);
    if (g_origUseProgram) {
        g_origUseProgram(program);
    }
}

FF_HIDDEN static void my_glDrawElements(GLenum mode, GLsizei count, GLenum type, const void* idx) {
    if (g_depthToggleOn.load(std::memory_order_relaxed) && g_origDrawElements) {
        GLuint cur = g_curProgram.load(std::memory_order_relaxed);
        if (cur != 0 && IsTargetProgram(cur)) {
            GLboolean wasDepth = glIsEnabled(GL_DEPTH_TEST);
            if (wasDepth) glDisable(GL_DEPTH_TEST);
            g_origDrawElements(mode, count, type, idx);
            if (wasDepth) glEnable(GL_DEPTH_TEST);
            return;
        }
    }
    if (g_origDrawElements) g_origDrawElements(mode, count, type, idx);
}

FF_HIDDEN static void my_glDrawArrays(GLenum mode, GLint first, GLsizei count) {
    if (g_depthToggleOn.load(std::memory_order_relaxed) && g_origDrawArrays) {
        GLuint cur = g_curProgram.load(std::memory_order_relaxed);
        if (cur != 0 && IsTargetProgram(cur)) {
            GLboolean wasDepth = glIsEnabled(GL_DEPTH_TEST);
            if (wasDepth) glDisable(GL_DEPTH_TEST);
            g_origDrawArrays(mode, first, count);
            if (wasDepth) glEnable(GL_DEPTH_TEST);
            return;
        }
    }
    if (g_origDrawArrays) g_origDrawArrays(mode, first, count);
}

FF_HIDDEN static void InstallDrawHooks() {
    int okCount = 0;
    void* s0 = DobbySymbolResolver(OBF("libGLESv2.so"), OBF("glUseProgram"));
    if (s0 && !g_origUseProgram) {
        int rc = DobbyHook(s0, reinterpret_cast<void*>(my_glUseProgram), reinterpret_cast<void**>(&g_origUseProgram));
        if (rc == 0) okCount++;
        else LOGE(OBF("DobbyHook glUseProgram failed: %d"), rc);
    }
    void* s1 = DobbySymbolResolver(OBF("libGLESv2.so"), OBF("glDrawElements"));
    if (s1 && !g_origDrawElements) {
        int rc = DobbyHook(s1, reinterpret_cast<void*>(my_glDrawElements), reinterpret_cast<void**>(&g_origDrawElements));
        if (rc == 0) okCount++;
        else LOGE(OBF("DobbyHook glDrawElements failed: %d"), rc);
    }
    void* s2 = DobbySymbolResolver(OBF("libGLESv2.so"), OBF("glDrawArrays"));
    if (s2 && !g_origDrawArrays) {
        int rc = DobbyHook(s2, reinterpret_cast<void*>(my_glDrawArrays), reinterpret_cast<void**>(&g_origDrawArrays));
        if (rc == 0) okCount++;
        else LOGE(OBF("DobbyHook glDrawArrays failed: %d"), rc);
    }
    LOGI(OBF("GLES2 hooks active: %d/3"), okCount);
}
#endif

// ============================================================
// 8. BACKGROUND SCANNER (FRESH LOCAL PLAYER EACH CYCLE)
// ============================================================
FF_HIDDEN static std::thread g_worker;

FF_HIDDEN static void RefreshTargets() {
    if (!g_resolved.load(std::memory_order_acquire)) return;
    if (!g_hasActiveSurface.load(std::memory_order_acquire)) return;

    int sw = g_screenW.load(std::memory_order_relaxed);
    int sh = g_screenH.load(std::memory_order_relaxed);
    if (sw <= 0 || sh <= 0) return;

    Cls clsSnap{};
    {
        std::lock_guard<std::mutex> lifeLock(g_life_mtx);
        if (!g_resolved.load(std::memory_order_acquire)) return;
        clsSnap = g_cls;
    }

    try {
        il2::ScopedThreadAttach attachGuard;

        void* cam = GetCamMain(clsSnap.g_CamMain);
        if (!IsPlausiblePtr(cam)) return;

        std::vector<void*> players;
        if (CollectPlayerCandidates(players, clsSnap.player) == 0) return;

        void* localPlayer = FindFreshLocalPlayer(players, clsSnap.g_IsLocal);
        if (!localPlayer) return;

        bool hasLocalTeam = false;
        int32_t localTeam = 0;
        if (clsSnap.g_TeamId) {
            hasLocalTeam = false;
            int32_t t = InvokeInt(clsSnap.g_TeamId, localPlayer, &hasLocalTeam);
            if (hasLocalTeam) localTeam = t;
        }

        float maxDist = 400.f;
        float widthRatio = 0.5f;
        {
            std::lock_guard<std::mutex> lk(g_cfg_mtx);
            maxDist = g_cfg.max_distance;
            widthRatio = g_cfg.width_ratio;
        }

        Vec3 camPos = GetPos(cam, clsSnap.m_GetPos);
        if (!IsValidVec3(camPos)) return;

        std::vector<Snap> nextSnaps;
        nextSnaps.reserve(players.size());

        for (void* p : players) {
            if (!IsPlausiblePtr(p) || p == localPlayer) continue;

            if (clsSnap.g_CurHP) {
                bool hpOk = false;
                float hp = InvokeFloat(clsSnap.g_CurHP, p, &hpOk);
                if (hpOk && hp <= 0.01f) continue;
            }
            if (hasLocalTeam && clsSnap.g_TeamId) {
                bool teamOk = false;
                int32_t pt = InvokeInt(clsSnap.g_TeamId, p, &teamOk);
                if (teamOk && pt == localTeam) continue;
            }

            void* headTF = clsSnap.m_GetHead ? InvokeObj(clsSnap.m_GetHead, p) : nullptr;
            void* hipTF  = clsSnap.m_GetHip  ? InvokeObj(clsSnap.m_GetHip,  p) : nullptr;
            void* rootTF = clsSnap.m_GetTf   ? InvokeObj(clsSnap.m_GetTf,   p) : nullptr;

            Vec3 wFeet = hipTF  ? GetPos(hipTF, clsSnap.m_GetPos)  : (rootTF ? GetPos(rootTF, clsSnap.m_GetPos) : GetPos(p, clsSnap.m_GetPos));
            Vec3 wHead = headTF ? GetPos(headTF, clsSnap.m_GetPos) : Vec3{wFeet.x, wFeet.y + 1.8f, wFeet.z};
            if (!IsValidVec3(wFeet) || !IsValidVec3(wHead)) continue;

            float dx = wFeet.x - camPos.x;
            float dy = wFeet.y - camPos.y;
            float dz = wFeet.z - camPos.z;
            float dist = std::sqrt(dx * dx + dy * dy + dz * dz);
            if (!IsFiniteFloat(dist) || dist > maxDist) continue;

            Snap s{};
            if (ProjectFeetHeadToBox(cam, wFeet, wHead, sw, sh, widthRatio, clsSnap.m_W2S, s)) {
                nextSnaps.push_back(s);
            }
        }

        std::lock_guard<std::mutex> lk(g_snaps_mtx);
        g_snaps.swap(nextSnaps);
    } catch (...) {
    }
}

FF_HIDDEN static void WorkerLoop() {
    rsleep(800, 1400);
    int resolveAttempts = 0;
    int scanMs = 150;

    while (g_running.load(std::memory_order_relaxed)) {
        if (!g_swapHooked.load(std::memory_order_relaxed) &&
            !g_hookWarnLogged.exchange(true, std::memory_order_acq_rel)) {
            LOGE(OBF("eglSwapBuffers hook inactive (check EGL/Vulkan or USE_DOBBY)"));
        }

        bool pauseDbg = true;
        {
            std::lock_guard<std::mutex> lk(g_cfg_mtx);
            pauseDbg = g_cfg.pause_on_debug;
            scanMs = g_cfg.scan_ms;
        }

        if (!(pauseDbg && is_debugged_cached())) {
            try {
                if (!g_resolved.load(std::memory_order_acquire) && resolveAttempts < 12) {
                    resolveAttempts++;
                    il2::ScopedThreadAttach attachGuard;
                    std::lock_guard<std::mutex> lifeLock(g_life_mtx);
                    ResolveClassesLocked();
                }
                if (g_resolved.load(std::memory_order_acquire)) {
                    RefreshTargets();
                }
            } catch (...) {
            }
        }

        int ms = jitter(scanMs, 35);
        if (ms < 80) ms = 80;
        sleep_interruptible_ms(ms);
    }
}

// ============================================================
// 9. GLES2 OVERLAY RENDERER
// ============================================================
FF_HIDDEN static GLuint g_espProg = 0;
FF_HIDDEN static GLint  g_aPosLoc = -1;
FF_HIDDEN static GLint  g_uColorLoc = -1;

FF_HIDDEN static GLuint CompileShader(GLenum type, const char* src) {
    GLuint s = glCreateShader(type);
    if (!s) return 0;
    glShaderSource(s, 1, &src, nullptr);
    glCompileShader(s);
    GLint ok = 0;
    glGetShaderiv(s, GL_COMPILE_STATUS, &ok);
    if (!ok) {
        glDeleteShader(s);
        return 0;
    }
    return s;
}

FF_HIDDEN static void EnsureESPProgram() {
    if (g_espProg != 0 && glIsProgram(g_espProg) == GL_TRUE) return;
    g_espProg = 0;
    g_aPosLoc = -1;
    g_uColorLoc = -1;

    static const char* vs =
        "attribute vec2 aPos;\n"
        "void main() {\n"
        "  gl_Position = vec4(aPos, 0.0, 1.0);\n"
        "}\n";
    static const char* fs =
        "precision mediump float;\n"
        "uniform vec4 uColor;\n"
        "void main() {\n"
        "  gl_FragColor = uColor;\n"
        "}\n";
    GLuint v = CompileShader(GL_VERTEX_SHADER, vs);
    GLuint f = CompileShader(GL_FRAGMENT_SHADER, fs);
    if (!v || !f) {
        if (v) glDeleteShader(v);
        if (f) glDeleteShader(f);
        return;
    }
    GLuint p = glCreateProgram();
    if (!p) {
        glDeleteShader(v);
        glDeleteShader(f);
        return;
    }
    glAttachShader(p, v);
    glAttachShader(p, f);
    glLinkProgram(p);
    glDeleteShader(v);
    glDeleteShader(f);

    GLint linked = 0;
    glGetProgramiv(p, GL_LINK_STATUS, &linked);
    if (!linked) {
        glDeleteProgram(p);
        return;
    }
    g_espProg   = p;
    g_aPosLoc   = glGetAttribLocation(p, OBF("aPos"));
    g_uColorLoc = glGetUniformLocation(p, OBF("uColor"));
}

FF_HIDDEN static void AppendRectVerts(std::vector<float>& out, float x, float y, float w, float h, int sw, int sh) {
    if (w <= 0.f || h <= 0.f || sw <= 0 || sh <= 0) return;
    float nx = (x / static_cast<float>(sw)) * 2.f - 1.f;
    float ny = 1.f - (y / static_cast<float>(sh)) * 2.f;
    float nw = (w / static_cast<float>(sw)) * 2.f;
    float nh = (h / static_cast<float>(sh)) * 2.f;

    float q[12] = {
        nx,      ny,
        nx + nw, ny,
        nx,      ny - nh,
        nx + nw, ny,
        nx + nw, ny - nh,
        nx,      ny - nh
    };
    out.insert(out.end(), q, q + 12);
}

FF_HIDDEN static void AppendBoxVerts(std::vector<float>& out, float x, float y, float w, float h, float t, int sw, int sh) {
    AppendRectVerts(out, x,         y,         w, t, sw, sh);
    AppendRectVerts(out, x,         y,         t, h, sw, sh);
    AppendRectVerts(out, x + w - t, y,         t, h, sw, sh);
    AppendRectVerts(out, x,         y + h - t, w, t, sw, sh);
}

FF_HIDDEN static void RenderESP() {
    if (!g_swapHooked.load(std::memory_order_acquire)) return;
    if (!g_hasActiveSurface.load(std::memory_order_acquire)) return;

    bool enabled = true;
    float thick = 2.f;
    float r = 1.f, g = 0.2f, b = 0.2f, a = 1.f;
    {
        std::lock_guard<std::mutex> lk(g_cfg_mtx);
        enabled = g_cfg.enable_esp;
        thick   = g_cfg.box_thickness;
        r = g_cfg.color_r;
        g = g_cfg.color_g;
        b = g_cfg.color_b;
        a = g_cfg.color_a;
    }
    if (!enabled) return;

    int sw = g_screenW.load(std::memory_order_relaxed);
    int sh = g_screenH.load(std::memory_order_relaxed);
    if (sw <= 0 || sh <= 0) return;

    std::vector<Snap> localSnaps;
    {
        std::lock_guard<std::mutex> lk(g_snaps_mtx);
        if (g_snaps.empty()) return;
        localSnaps = g_snaps;
    }

    EnsureESPProgram();
    if (g_espProg == 0 || g_aPosLoc < 0) return;

    std::vector<float> verts;
    verts.reserve(localSnaps.size() * 48);
    for (const auto& s : localSnaps) {
        AppendBoxVerts(verts, s.x, s.y, s.w, s.h, thick, sw, sh);
    }
    if (verts.empty()) return;

    GLuint prevProg = GetEffectiveProgram();
    GLint prevBuf = 0;
    glGetIntegerv(GL_ARRAY_BUFFER_BINDING, &prevBuf);

    GLboolean depthWasEnabled = glIsEnabled(GL_DEPTH_TEST);
    GLboolean blendWasEnabled = glIsEnabled(GL_BLEND);
    GLboolean cullWasEnabled  = glIsEnabled(GL_CULL_FACE);

    if (depthWasEnabled) glDisable(GL_DEPTH_TEST);
    if (cullWasEnabled)  glDisable(GL_CULL_FACE);
    if (!blendWasEnabled) glEnable(GL_BLEND);
    glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);

    glUseProgram(g_espProg);
    g_curProgram.store(g_espProg, std::memory_order_relaxed);
    glBindBuffer(GL_ARRAY_BUFFER, 0);
    if (g_uColorLoc >= 0) {
        glUniform4f(g_uColorLoc, r, g, b, a);
    }
    glEnableVertexAttribArray(static_cast<GLuint>(g_aPosLoc));
    glVertexAttribPointer(static_cast<GLuint>(g_aPosLoc), 2, GL_FLOAT, GL_FALSE, 0, verts.data());
    glDrawArrays(GL_TRIANGLES, 0, static_cast<GLsizei>(verts.size() / 2));
    glDisableVertexAttribArray(static_cast<GLuint>(g_aPosLoc));

    GLuint restoreProg = (prevProg != 0 && glIsProgram(prevProg) == GL_TRUE) ? prevProg : 0u;
    glUseProgram(restoreProg);
    g_curProgram.store(restoreProg, std::memory_order_relaxed);
    glBindBuffer(GL_ARRAY_BUFFER, static_cast<GLuint>(prevBuf));

    if (!blendWasEnabled) glDisable(GL_BLEND);
    if (cullWasEnabled)   glEnable(GL_CULL_FACE);
    if (depthWasEnabled)  glEnable(GL_DEPTH_TEST);
}

// ============================================================
// 10. EGL HOOK & LIFECYCLE
// ============================================================
typedef EGLBoolean (*eglSwap_t)(EGLDisplay, EGLSurface);
FF_HIDDEN static eglSwap_t g_origSwap = nullptr;
FF_HIDDEN static std::atomic<int> g_frame{0};
FF_HIDDEN static std::atomic<bool> g_inited{false};

FF_HIDDEN static EGLBoolean my_eglSwap(EGLDisplay d, EGLSurface s) {
    if (d != EGL_NO_DISPLAY && s != EGL_NO_SURFACE) {
        EGLint w = 0, h = 0;
        if (eglQuerySurface(d, s, EGL_WIDTH, &w) == EGL_TRUE &&
            eglQuerySurface(d, s, EGL_HEIGHT, &h) == EGL_TRUE &&
            w >= 64 && h >= 64) {
            uintptr_t surfAddr = reinterpret_cast<uintptr_t>(s);
            uintptr_t prevSurf = g_activeSurface.exchange(surfAddr, std::memory_order_acq_rel);
            if (prevSurf != surfAddr) {
                g_espProg = 0;
                g_aPosLoc = -1;
                g_uColorLoc = -1;
            }
            g_hasActiveSurface.store(true, std::memory_order_release);
            g_screenW.store(w, std::memory_order_relaxed);
            g_screenH.store(h, std::memory_order_relaxed);

            int stride = 1;
            {
                std::lock_guard<std::mutex> lk(g_cfg_mtx);
                stride = (g_cfg.render_stride > 0) ? g_cfg.render_stride : 1;
            }
            if ((g_frame.fetch_add(1, std::memory_order_relaxed) % stride) == 0) {
                RenderESP();
            }
        }
    } else {
        g_hasActiveSurface.store(false, std::memory_order_release);
    }
    return g_origSwap ? g_origSwap(d, s) : EGL_FALSE;
}

FF_HIDDEN static void WaitForIl2Cpp() {
    for (int i = 0; i < 40; i++) {
        if (!g_running.load(std::memory_order_relaxed) ||
            g_abortInit.load(std::memory_order_relaxed)) {
            return;
        }
        if (proc_has_once(OBF("libil2cpp.so"))) {
            rsleep(200, 350);
            return;
        }
        rsleep(250, 400);
    }
}

FF_HIDDEN static bool IsInitCancelled() {
    return !g_running.load(std::memory_order_relaxed) ||
           g_abortInit.load(std::memory_order_relaxed);
}

FF_HIDDEN static void DoInit() {
    std::lock_guard<std::mutex> lifeLock(g_life_mtx);
    if (g_inited.load(std::memory_order_acquire)) return;

    g_abortInit.store(false, std::memory_order_release);
    g_running.store(true, std::memory_order_release);
    g_hookWarnLogged.store(false, std::memory_order_release);
    g_tracerChecked.store(false, std::memory_order_release);

    WaitForIl2Cpp();
    if (IsInitCancelled()) return;

    {
        il2::ScopedThreadAttach attachGuard;
        if (!IsInitCancelled()) {
            try {
                ResolveClassesLocked();
            } catch (...) {
            }
        }
    }
    if (IsInitCancelled()) return;

#ifdef USE_DOBBY
    void* s = DobbySymbolResolver(OBF("libEGL.so"), OBF("eglSwapBuffers"));
    if (s && !g_origSwap && !IsInitCancelled()) {
        int rc = DobbyHook(s, reinterpret_cast<void*>(my_eglSwap), reinterpret_cast<void**>(&g_origSwap));
        if (rc == 0) {
            g_swapHooked.store(true, std::memory_order_release);
        } else {
            g_swapHooked.store(false, std::memory_order_release);
            LOGE(OBF("DobbyHook eglSwapBuffers failed: %d"), rc);
        }
    } else if (!s) {
        g_swapHooked.store(false, std::memory_order_release);
        LOGE(OBF("DobbySymbolResolver failed for eglSwapBuffers"));
    }
    if (!IsInitCancelled()) {
        InstallDrawHooks();
    }
#else
    g_swapHooked.store(false, std::memory_order_release);
    LOGE(OBF("USE_DOBBY disabled: eglSwapBuffers hook skipped"));
#endif

    if (IsInitCancelled()) return;

    if (!g_worker.joinable()) {
        g_worker = std::thread(WorkerLoop);
    }
    g_inited.store(true, std::memory_order_release);
    LOGI(OBF("ESP v3.13 initialized (swapHook=%d)"), g_swapHooked.load(std::memory_order_acquire) ? 1 : 0);
}

FF_JNI_EXPORT jint JNI_OnLoad(JavaVM*, void*) {
    std::thread([] {
        rsleep(500, 900);
        DoInit();
    }).detach();
    return JNI_VERSION_1_6;
}

FF_HIDDEN static std::string JStringToStd(JNIEnv* env, jstring js) {
    if (!env || !js) return {};
    const char* chars = env->GetStringUTFChars(js, nullptr);
    if (!chars) return {};
    std::string out(chars);
    env->ReleaseStringUTFChars(js, chars);
    return out;
}

FF_JNI_EXPORT void JNICALL Java_com_ff_esp_Native_setBuildConfig(
    JNIEnv* env, jclass,
    jstring playerNs, jstring playerClass,
    jstring hpName, jstring localName, jstring teamName,
    jstring headName, jstring hipName, jstring findIcall) {
    {
        std::lock_guard<std::mutex> lk(g_build_mtx);
        g_buildCfg.playerNs          = JStringToStd(env, playerNs);
        g_buildCfg.playerClass       = JStringToStd(env, playerClass);
        g_buildCfg.hpPropOrMethod    = JStringToStd(env, hpName);
        g_buildCfg.localPropOrMethod = JStringToStd(env, localName);
        g_buildCfg.teamProp          = JStringToStd(env, teamName);
        g_buildCfg.headMethod        = JStringToStd(env, headName);
        g_buildCfg.hipMethod         = JStringToStd(env, hipName);
        g_buildCfg.findIcall         = JStringToStd(env, findIcall);
    }
    std::lock_guard<std::mutex> lifeLock(g_life_mtx);
    g_resolved.store(false, std::memory_order_release);
    g_icallSearched = false;
    g_FindObjects = nullptr;
    g_cls = Cls{};
}

FF_JNI_EXPORT void JNICALL Java_com_ff_esp_Native_setPlayerPointers(
    JNIEnv* env, jclass, jlongArray ptrs) {
    std::vector<void*> nextList;
    if (env && ptrs) {
        jsize len = env->GetArrayLength(ptrs);
        if (len > 0) {
            if (len > 256) len = 256;
            std::vector<jlong> raw(static_cast<size_t>(len));
            env->GetLongArrayRegion(ptrs, 0, len, raw.data());
            nextList.reserve(static_cast<size_t>(len));
            for (jlong v : raw) {
                void* p = reinterpret_cast<void*>(static_cast<uintptr_t>(v));
                if (IsPlausiblePtr(p)) nextList.push_back(p);
            }
        }
    }
    std::lock_guard<std::mutex> lk(g_build_mtx);
    g_injectedPlayers.swap(nextList);
}

FF_JNI_EXPORT void JNICALL Java_com_ff_esp_Native_setConfig(
    JNIEnv*, jclass, jfloat maxDist, jfloat thick) {
    std::lock_guard<std::mutex> lk(g_cfg_mtx);
    if (maxDist > 0.f) g_cfg.max_distance  = maxDist;
    if (thick > 0.f)   g_cfg.box_thickness = thick;
}

FF_JNI_EXPORT void JNICALL Java_com_ff_esp_Native_setTiming(
    JNIEnv*, jclass, jint scanMs, jint renderStride) {
    std::lock_guard<std::mutex> lk(g_cfg_mtx);
    if (scanMs >= 80 && scanMs <= 5000) g_cfg.scan_ms = scanMs;
    if (renderStride >= 1 && renderStride <= 10) g_cfg.render_stride = renderStride;
}

FF_JNI_EXPORT void JNICALL Java_com_ff_esp_Native_setBoxStyle(
    JNIEnv*, jclass, jboolean enableEsp, jfloat widthRatio, jfloat r, jfloat g, jfloat b, jfloat a) {
    std::lock_guard<std::mutex> lk(g_cfg_mtx);
    g_cfg.enable_esp = (enableEsp != JNI_FALSE);
    if (widthRatio > 0.05f && widthRatio < 3.0f) g_cfg.width_ratio = widthRatio;
    g_cfg.color_r = r;
    g_cfg.color_g = g;
    g_cfg.color_b = b;
    g_cfg.color_a = a;
}

FF_JNI_EXPORT void JNICALL Java_com_ff_esp_Native_setTargetPrograms(
    JNIEnv* env, jclass, jboolean enabled, jintArray programIds) {
    g_depthToggleOn.store(enabled != JNI_FALSE, std::memory_order_relaxed);
    std::lock_guard<std::mutex> lk(g_prog_mtx);
    g_targetPrograms.clear();
    if (!env || !programIds) return;
    jsize len = env->GetArrayLength(programIds);
    if (len <= 0) return;
    if (len > 128) len = 128;
    std::vector<jint> tmp(static_cast<size_t>(len));
    env->GetIntArrayRegion(programIds, 0, len, tmp.data());
    for (jint id : tmp) {
        if (id > 0) g_targetPrograms.push_back(static_cast<GLuint>(id));
    }
}

FF_JNI_EXPORT void JNICALL Java_com_ff_esp_Native_shutdown(JNIEnv*, jclass) {
    g_abortInit.store(true, std::memory_order_release);
    g_running.store(false, std::memory_order_release);
    g_cv.notify_all();

    if (g_worker.joinable()) {
        g_worker.join();
    }

    std::lock_guard<std::mutex> lifeLock(g_life_mtx);
    g_inited.store(false, std::memory_order_release);
    g_resolved.store(false, std::memory_order_release);
    g_swapHooked.store(false, std::memory_order_release);
    g_hasActiveSurface.store(false, std::memory_order_release);
    g_activeSurface.store(0, std::memory_order_release);
    g_hookWarnLogged.store(false, std::memory_order_release);
    {
        std::lock_guard<std::mutex> lk(g_snaps_mtx);
        g_snaps.clear();
    }
    {
        std::lock_guard<std::mutex> lk(g_prog_mtx);
        g_targetPrograms.clear();
    }
    {
        std::lock_guard<std::mutex> lk(g_build_mtx);
        g_injectedPlayers.clear();
    }
}
