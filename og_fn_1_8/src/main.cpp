// og_fn_1_8 | C++20 | Windows 11 x64 | MSVC v143 (VS 2022) | target: FortniteClient-Win64-Shipping.exe (Fortnite 1.8, UE4.16-4.19 era)
// build: open og_fn_1_8.sln, select Release|x64, Build. or: msbuild og_fn_1_8.sln /p:Configuration=Release /p:Platform=x64
//
// scope: external read-only esp + aimbot for OG Fortnite 1.8 private/bot-lobby projects.
// no injection, no patching, no driver. ReadProcessMemory only.
// if the target runs EAC/BE, swap rpm() to an indirect NtReadVirtualMemory syscall stub
// (defeats userland hooks; caught by kernel callbacks / handle stripping) and move overlay to a hijacked present.
//
// OFFSETS: every value in namespace offsets is a per-build derivation. 1.8 is UE4.16-ish (pre-4.20 layout shift),
// so several offsets differ from S7+/10.40. confirm against your 1.8 project's SDK dump / ReClass before expecting draws.

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dwmapi.h>
#include <tlhelp32.h>
#include <cstdint>
#include <cstdio>
#include <cwchar>
#include <cmath>
#include <cstring>
#include <cstdlib>
#include <vector>
#include <optional>
#include <thread>
#include <atomic>
#include <mutex>
#include <algorithm>
#include <array>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "dwmapi.lib")

namespace cfg {
    inline constexpr float    fov_radius_px   = 180.0f; // aimbot pick radius around crosshair
    inline constexpr float    aim_smooth      = 5.0f;   // >1 = slower/smoother; 1 = snap
    inline constexpr float    max_esp_dist_m  = 400.0f;
    inline constexpr int      vk_aim          = VK_RBUTTON;
    inline constexpr int      vk_toggle_esp   = VK_F1;
    inline constexpr int      vk_toggle_aim   = VK_F2;
    inline constexpr int      vk_exit         = VK_END;
    inline constexpr COLORREF col_box         = RGB(120, 220, 255);
    inline constexpr COLORREF col_line        = RGB(120, 220, 255);
    inline constexpr COLORREF col_text        = RGB(225, 225, 225);
}

// 1.8 (UE4.16/4.19 era) offsets. 1.8 predates the 4.20 struct/layout shift, so these differ from 10.40.
// These are the common 1.8 layout values; private 1.8 forks may still drift. confirm with your dump.
// how to re-derive:
//   GWORLD:            sig "48 8B 1D ? ? ? ? 48 85 DB 74 3B 41" (rip-rel) or dump UWorld*.
//   GAME_INSTANCE:     UWorld::OwningGameInstance
//   LOCAL_PLAYERS:     UGameInstance::LocalPlayers (TArray)
//   PLAYER_CONTROLLER: ULocalPlayer::PlayerController
//   ACKNOWLEDGED_PAWN: APlayerController::AcknowledgedPawn
//   PLAYER_CAMERA_MGR: APlayerController::PlayerCameraManager
//   ROOT_COMPONENT:    AActor::RootComponent
//   PERSISTENT_LEVEL:  UWorld::PersistentLevel
//   AACTORS:           ULevel::AActors (TArray)
//   MESH:              ACharacter::Mesh
//   COMPONENT_TO_WORLD: USceneComponent::ComponentToWorld
//   BONE_ARRAY:        USkinnedMeshComponent::CachedComponentSpaceTransforms / ComponentSpaceTransformsArray (name varies 1.8)
namespace offsets {
    inline constexpr uintptr_t GWORLD               = 0x5E2D7E0; // FILL/confirm: 1.8 UWorld* (common 1.8 dump value; sig-scan to be safe)

    inline constexpr uintptr_t GAME_INSTANCE        = 0x188;     // UWorld::OwningGameInstance (1.8)
    inline constexpr uintptr_t LOCAL_PLAYERS        = 0x38;      // UGameInstance::LocalPlayers
    inline constexpr uintptr_t PLAYER_CONTROLLER     = 0x30;      // ULocalPlayer::PlayerController
    inline constexpr uintptr_t LOCAL_PAWN            = 0x3A0;     // APlayerController::AcknowledgedPawn (1.8, pre-4.20 layout)
    inline constexpr uintptr_t PLAYER_CAMERA_MGR    = 0x3E0;     // APlayerController::PlayerCameraManager (1.8)

    inline constexpr uintptr_t ROOT_COMPONENT       = 0x188;     // AActor::RootComponent (1.8)
    inline constexpr uintptr_t RELATIVE_LOCATION    = 0x011C;    // USceneComponent::RelativeLocation

    inline constexpr uintptr_t PERSISTENT_LEVEL      = 0x30;      // UWorld::PersistentLevel
    inline constexpr uintptr_t AACTORS              = 0xA0;      // ULevel::AActors (TArray.Data) (1.8)
    inline constexpr uintptr_t AACTORS_COUNT        = 0xA8;      // ULevel::AActors (TArray.Count)

    inline constexpr uintptr_t MESH                 = 0x3F0;     // ACharacter::Mesh (1.8)
    inline constexpr uintptr_t COMPONENT_TO_WORLD   = 0x1C0;     // USceneComponent::ComponentToWorld (FTransform)
    inline constexpr uintptr_t BONE_ARRAY           = 0x408;     // USkinnedMeshComponent cached bone array (1.8 name/layout varies; confirm)
    inline constexpr uintptr_t BONE_ARRAY_COUNT     = 0x410;

    inline constexpr uintptr_t PLAYER_STATE         = 0x390;     // APawn::PlayerState (1.8)
    inline constexpr uintptr_t TEAM_INDEX           = 0x0E48;    // AFortPlayerStateAthena::TeamIndex (1.8 dump; confirm)

    // camera cache POV lives inside PlayerCameraManager; 1.8 layout differs from 10.40.
    // FILL: dump APlayerCameraManager->CameraCachePrivate.POV for your 1.8 build.
    inline constexpr uintptr_t CAM_LOC              = 0x3F0;     // FILL: CameraCachePrivate.POV.Location (1.8 typical)
    inline constexpr uintptr_t CAM_ROT              = 0x3FC;     // FILL: POV.Rotation
    inline constexpr uintptr_t CAM_FOV              = 0x408;     // FILL: POV.FOV
}

struct vec3 {
    float x{}, y{}, z{};
    vec3 operator+(const vec3& o) const { return {x + o.x, y + o.y, z + o.z}; }
    vec3 operator-(const vec3& o) const { return {x - o.x, y - o.y, z - o.z}; }
    vec3 operator*(float s) const { return {x * s, y * s, z * s}; }
    float dot(const vec3& o) const { return x * o.x + y * o.y + z * o.z; }
    float len() const { return std::sqrt(x * x + y * y + z * z); }
};

struct view_info {
    vec3  location{};
    vec3  rotation{}; // pitch, yaw, roll degrees
    float fov{90.0f};
};

struct target_t {
    vec3  screen_head{};
    vec3  screen_base{};
    float dist_m{};
};

static std::atomic<bool> g_run{true};
static std::atomic<bool> g_esp{true};
static std::atomic<bool> g_aim{true};

static HANDLE    g_proc     = nullptr;
static uintptr_t g_base     = 0;
static DWORD     g_pid      = 0;
static int       g_screen_w = 0;
static int       g_screen_h = 0;

static std::vector<target_t> g_targets;
static std::mutex            g_targets_mu;

struct debug_t {
    bool     attached = false;
    bool     uworld_ok = false;
    bool     local_ok = false;
    bool     level_ok = false;
    bool     cam_ok = false;
    int      actor_count = 0;
    int      mesh_count = 0;
    int      bone_ok = 0;
    int      w2s_ok = 0;
    int      targets = 0;
    uintptr_t uworld = 0;
    float    cam_fov = 0.0f;
};
static debug_t g_dbg;
static std::mutex g_dbg_mu;

template<typename T>
static std::optional<T> rpm(uintptr_t addr) {
    T value{};
    SIZE_T read = 0;
    // ReadProcessMemory: fine for no-AC bot lobbies. on protected targets this is userland-hooked
    // and handle-checked; replace with indirect NtReadVirtualMemory syscall (defeats userland hooks,
    // still visible to ObRegisterCallbacks / kernel handle telemetry).
    if (!ReadProcessMemory(g_proc, reinterpret_cast<LPCVOID>(addr), &value, sizeof(T), &read) || read != sizeof(T)) {
        return std::nullopt;
    }
    return value;
}

template<typename T>
static bool rpm_raw(uintptr_t addr, T* out, size_t count) {
    SIZE_T read = 0;
    return ReadProcessMemory(g_proc, reinterpret_cast<LPCVOID>(addr), out, sizeof(T) * count, &read)
        && read == sizeof(T) * count;
}

static std::optional<uintptr_t> rpm_ptr(uintptr_t addr) {
    auto v = rpm<uintptr_t>(addr);
    if (!v || *v < 0x10000) return std::nullopt; // basic sanity, catches null/garbage
    return v;
}

static uintptr_t g_gworld_rva = 0; // resolved at runtime (sig-scan fallback)

static DWORD find_pid(const wchar_t* name) {
    DWORD pid = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, name) == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static uintptr_t find_module_base(DWORD pid, const wchar_t* name) {
    uintptr_t base = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, name) == 0) { base = reinterpret_cast<uintptr_t>(me.modBaseAddr); break; }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return base;
}

static std::optional<uintptr_t> find_module_size(DWORD pid, const wchar_t* name) {
    std::optional<uintptr_t> size;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return size;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, name) == 0) { size = static_cast<uintptr_t>(me.modBaseSize); break; }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return size;
}

static std::vector<uint8_t> read_module_image(uintptr_t base, size_t size) {
    std::vector<uint8_t> buf(size);
    SIZE_T read = 0;
    if (!ReadProcessMemory(g_proc, reinterpret_cast<LPCVOID>(base), buf.data(), size, &read) || read == 0) {
        return {};
    }
    buf.resize(read);
    return buf;
}

static std::optional<uintptr_t> pattern_scan_rva(const std::vector<uint8_t>& img, const char* pattern) {
    // pattern like "48 8B 1D ? ? ? ?" 
    std::vector<int> bytes;
    for (const char* p = pattern; *p; ) {
        while (*p == ' ') ++p;
        if (!*p) break;
        if (*p == '?') { bytes.push_back(-1); ++p; if (*p == '?') ++p; }
        else {
            char* end = nullptr;
            long v = std::strtol(p, &end, 16);
            bytes.push_back(static_cast<int>(v));
            p = end;
        }
    }
    if (bytes.empty()) return std::nullopt;
    const size_t n = bytes.size();
    for (size_t i = 0; i + n <= img.size(); ++i) {
        bool ok = true;
        for (size_t j = 0; j < n; ++j) {
            if (bytes[j] != -1 && img[i + j] != static_cast<uint8_t>(bytes[j])) { ok = false; break; }
        }
        if (ok) return static_cast<uintptr_t>(i);
    }
    return std::nullopt;
}

static std::optional<uintptr_t> resolve_gworld_rva() {
    // 1) try the hardcoded RVA first
    if (offsets::GWORLD != 0) {
        auto p = rpm_ptr(g_base + offsets::GWORLD);
        if (p) return offsets::GWORLD;
    }

    // 2) sig-scan for common GWorld patterns (UE4 1.7/1.8 era)
    const wchar_t* exe = L"FortniteClient-Win64-Shipping.exe";
    auto mod_size = find_module_size(g_pid, exe);
    if (!mod_size || *mod_size < 0x1000) return std::nullopt;
    // cap read to 64MB to avoid huge allocations; GWorld ref is usually in .text early enough
    const size_t scan_size = static_cast<size_t>(std::min<uintptr_t>(*mod_size, 64ull * 1024ull * 1024ull));
    auto img = read_module_image(g_base, scan_size);
    if (img.empty()) return std::nullopt;

    struct sig_t { const char* pat; size_t instr_off; size_t instr_len; };
    const sig_t sigs[] = {
        // mov rbx, [rip+disp32]; test rbx, rbx ... common 1.7-1.8
        { "48 8B 1D ? ? ? ? 48 85 DB 74", 3, 7 },
        // mov rax, [rip+disp32] ; mov rcx, [rax+...]
        { "48 8B 05 ? ? ? ? 4D 8B C2", 3, 7 },
        { "48 8B 05 ? ? ? ? 48 8B 88", 3, 7 },
        { "48 8B 1D ? ? ? ? 48 85 DB 75", 3, 7 },
    };

    for (const auto& s : sigs) {
        auto rva = pattern_scan_rva(img, s.pat);
        if (!rva) continue;
        const size_t instr = *rva + s.instr_off;
        if (instr + 4 > img.size()) continue;
        int32_t disp = 0;
        std::memcpy(&disp, &img[instr], sizeof(disp));
        const uintptr_t gworld_rva = *rva + s.instr_len + static_cast<uintptr_t>(static_cast<int64_t>(disp));
        // validate: the pointer at base+gworld_rva should look like a UWorld
        auto candidate = rpm_ptr(g_base + gworld_rva);
        if (!candidate) continue;
        // extra sanity: read OwningGameInstance-ish at a few plausible offsets
        for (uintptr_t gi_off : { (uintptr_t)0x188, (uintptr_t)0x190, (uintptr_t)0x180, (uintptr_t)0x1A0 }) {
            auto gi = rpm_ptr(*candidate + gi_off);
            if (gi) {
                std::printf("[+] GWorld sig hit rva=0x%llx -> gworld=0x%llx (gi_off=0x%llx)\n",
                    static_cast<unsigned long long>(gworld_rva),
                    static_cast<unsigned long long>(*candidate),
                    static_cast<unsigned long long>(gi_off));
                return gworld_rva;
            }
        }
        // still return first valid pointer if chain sanity didn't match (offsets may differ)
        std::printf("[+] GWorld sig hit rva=0x%llx (weak validate)\n", static_cast<unsigned long long>(gworld_rva));
        return gworld_rva;
    }

    return std::nullopt;
}

static bool attach() {
    const wchar_t* exe = L"FortniteClient-Win64-Shipping.exe";
    DWORD pid = find_pid(exe);
    if (!pid) {
        std::fprintf(stderr, "[!] process not found: %ls (launch the game first)\n", exe);
        return false;
    }
    g_base = find_module_base(pid, exe);
    if (!g_base) {
        std::fprintf(stderr, "[!] module base not found\n");
        return false;
    }
    // minimal rights. PROCESS_ALL_ACCESS is noisy and unnecessary for read-only.
    g_proc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!g_proc) {
        std::fprintf(stderr, "[!] OpenProcess failed: %lu (run as admin if needed)\n", GetLastError());
        return false;
    }
    g_pid = pid;
    std::printf("[+] attached pid=%lu base=0x%llx\n", pid, static_cast<unsigned long long>(g_base));
    return true;
}

// FTransform in UE4: { FQuat rotation[4 floats], FVector translation[4 floats including pad], FVector scale[4 floats including pad] } = 0x30 bytes
struct ftransform {
    float rot[4];
    float trans[4];
    float scale[4];
};

struct matrix3x4 {
    float m[3][4];
};

static matrix3x4 matrix_from_transform(const ftransform& t) {
    matrix3x4 out{};
    const float x2 = t.rot[0] + t.rot[0];
    const float y2 = t.rot[1] + t.rot[1];
    const float z2 = t.rot[2] + t.rot[2];

    const float xx2 = t.rot[0] * x2;
    const float yy2 = t.rot[1] * y2;
    const float zz2 = t.rot[2] * z2;
    const float yz2 = t.rot[1] * z2;
    const float wx2 = t.rot[3] * x2;
    const float xy2 = t.rot[0] * y2;
    const float wz2 = t.rot[3] * z2;
    const float xz2 = t.rot[0] * z2;
    const float wy2 = t.rot[3] * y2;

    out.m[0][0] = (1.0f - (yy2 + zz2)) * t.scale[0];
    out.m[0][1] = (xy2 - wz2) * t.scale[1];
    out.m[0][2] = (xz2 + wy2) * t.scale[2];
    out.m[0][3] = t.trans[0];

    out.m[1][0] = (xy2 + wz2) * t.scale[0];
    out.m[1][1] = (1.0f - (xx2 + zz2)) * t.scale[1];
    out.m[1][2] = (yz2 - wx2) * t.scale[2];
    out.m[1][3] = t.trans[1];

    out.m[2][0] = (xz2 - wy2) * t.scale[0];
    out.m[2][1] = (yz2 + wx2) * t.scale[1];
    out.m[2][2] = (1.0f - (xx2 + yy2)) * t.scale[2];
    out.m[2][3] = t.trans[2];
    return out;
}

static matrix3x4 matrix_multiply(const matrix3x4& a, const matrix3x4& b) {
    // affine 3x4: out.R = a.R * b.R, out.T = a.R * b.T + a.T
    matrix3x4 out{};
    for (int row = 0; row < 3; ++row) {
        for (int col = 0; col < 3; ++col) {
            out.m[row][col] =
                a.m[row][0] * b.m[0][col] +
                a.m[row][1] * b.m[1][col] +
                a.m[row][2] * b.m[2][col];
        }
        out.m[row][3] =
            a.m[row][0] * b.m[0][3] +
            a.m[row][1] * b.m[1][3] +
            a.m[row][2] * b.m[2][3] +
            a.m[row][3];
    }
    return out;
}

static std::optional<vec3> get_bone_world(uintptr_t mesh, int bone_id) {
    auto bone_array = rpm_ptr(mesh + offsets::BONE_ARRAY);
    if (!bone_array) return std::nullopt;

    auto bone_count = rpm<int>(mesh + offsets::BONE_ARRAY_COUNT);
    if (!bone_count || bone_id < 0 || bone_id >= *bone_count) return std::nullopt;

    ftransform bone{};
    const uintptr_t bone_addr = *bone_array + static_cast<uintptr_t>(bone_id) * sizeof(ftransform);
    if (!rpm_raw<ftransform>(bone_addr, &bone, 1)) return std::nullopt;

    ftransform c2w{};
    if (!rpm_raw<ftransform>(mesh + offsets::COMPONENT_TO_WORLD, &c2w, 1)) {
        // fallback: return component-space translation only (close enough for nearby targets)
        return vec3{bone.trans[0], bone.trans[1], bone.trans[2]};
    }

    const matrix3x4 bone_m = matrix_from_transform(bone);
    const matrix3x4 c2w_m  = matrix_from_transform(c2w);
    const matrix3x4 out_m  = matrix_multiply(c2w_m, bone_m);
    return vec3{out_m.m[0][3], out_m.m[1][3], out_m.m[2][3]};
}

static std::optional<vec3> world_to_screen(const vec3& world, const view_info& cam) {
    // UE4 rotation: pitch=X, yaw=Y, roll=Z in degrees. roll ignored (stable for FPS aim/esp).
    constexpr float pi = 3.14159265358979323846f;
    const float pitch = cam.rotation.x * pi / 180.0f;
    const float yaw   = cam.rotation.y * pi / 180.0f;

    const float sp = std::sin(pitch), cp = std::cos(pitch);
    const float sy = std::sin(yaw),   cy = std::cos(yaw);

    const vec3 delta = world - cam.location;

    // camera-space transform (yaw+pitch, no roll)
    const float cam_x = delta.dot(vec3{ cp * cy, cp * sy, sp });       // forward
    const float cam_y = delta.dot(vec3{ sy, -cy, 0.0f });              // right
    const float cam_z = delta.dot(vec3{ -sp * cy, -sp * sy, cp });     // up

    if (cam_x <= 1.0f) return std::nullopt; // behind camera

    const float fov_rad = cam.fov * pi / 180.0f;
    const float tan_half = std::tan(fov_rad * 0.5f);
    const float aspect = static_cast<float>(g_screen_w) / static_cast<float>(g_screen_h);
    if (tan_half <= 0.0001f || aspect <= 0.0001f) return std::nullopt;

    const float sx  = (static_cast<float>(g_screen_w) * 0.5f) * (1.0f + (cam_y / (cam_x * tan_half * aspect)));
    const float sy2 = (static_cast<float>(g_screen_h) * 0.5f) * (1.0f - (cam_z / (cam_x * tan_half)));

    if (sx < -200.0f || sx > static_cast<float>(g_screen_w) + 200.0f) return std::nullopt;
    if (sy2 < -200.0f || sy2 > static_cast<float>(g_screen_h) + 200.0f) return std::nullopt;

    return vec3{sx, sy2, cam_x};
}

static view_info read_camera(uintptr_t player_controller) {
    view_info v{};
    auto cam_mgr = rpm_ptr(player_controller + offsets::PLAYER_CAMERA_MGR);
    if (!cam_mgr) return v;

    const uintptr_t base = *cam_mgr;
    auto loc = rpm<vec3>(base + offsets::CAM_LOC);
    auto rot = rpm<vec3>(base + offsets::CAM_ROT);
    auto fov = rpm<float>(base + offsets::CAM_FOV);

    if (loc) v.location = *loc;
    if (rot) v.rotation = *rot;
    if (fov && *fov > 1.0f && *fov < 180.0f) v.fov = *fov;
    return v;
}

static void update_loop() {
    while (g_run.load(std::memory_order_relaxed)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(8)); // ~120hz

        debug_t dbg{};
        dbg.attached = (g_proc != nullptr);

        const uintptr_t gworld_rva = (g_gworld_rva != 0) ? g_gworld_rva : offsets::GWORLD;
        auto uworld = rpm_ptr(g_base + gworld_rva);
        if (!uworld) { std::lock_guard<std::mutex> lk(g_dbg_mu); g_dbg = dbg; continue; }
        dbg.uworld_ok = true;
        dbg.uworld = *uworld;

        auto game_inst = rpm_ptr(*uworld + offsets::GAME_INSTANCE);
        if (!game_inst) { std::lock_guard<std::mutex> lk(g_dbg_mu); g_dbg = dbg; continue; }

        auto local_players = rpm_ptr(*game_inst + offsets::LOCAL_PLAYERS);
        if (!local_players) { std::lock_guard<std::mutex> lk(g_dbg_mu); g_dbg = dbg; continue; }

        auto local_player = rpm_ptr(*local_players); // LocalPlayers[0]
        if (!local_player) { std::lock_guard<std::mutex> lk(g_dbg_mu); g_dbg = dbg; continue; }

        auto player_controller = rpm_ptr(*local_player + offsets::PLAYER_CONTROLLER);
        if (!player_controller) { std::lock_guard<std::mutex> lk(g_dbg_mu); g_dbg = dbg; continue; }

        dbg.local_ok = true;
        auto local_pawn = rpm_ptr(*player_controller + offsets::LOCAL_PAWN);

        auto persistent_level = rpm_ptr(*uworld + offsets::PERSISTENT_LEVEL);
        if (!persistent_level) { std::lock_guard<std::mutex> lk(g_dbg_mu); g_dbg = dbg; continue; }
        dbg.level_ok = true;

        auto actors_array = rpm_ptr(*persistent_level + offsets::AACTORS);
        auto actors_count = rpm<int>(*persistent_level + offsets::AACTORS_COUNT);
        if (!actors_array || !actors_count) { std::lock_guard<std::mutex> lk(g_dbg_mu); g_dbg = dbg; continue; }
        const int count = *actors_count;
        dbg.actor_count = count;
        if (count <= 0 || count > 20000) { std::lock_guard<std::mutex> lk(g_dbg_mu); g_dbg = dbg; continue; }

        view_info cam = read_camera(*player_controller);
        dbg.cam_fov = cam.fov;
        if (cam.fov < 1.0f || cam.fov > 180.0f) { std::lock_guard<std::mutex> lk(g_dbg_mu); g_dbg = dbg; continue; }
        dbg.cam_ok = true;

        // local team for friendly filter (skip if not present in build)
        int local_team = -1;
        if (local_pawn) {
            auto local_ps = rpm_ptr(*local_pawn + offsets::PLAYER_STATE);
            if (local_ps) {
                auto t = rpm<uint8_t>(*local_ps + offsets::TEAM_INDEX);
                if (t) local_team = static_cast<int>(*t);
            }
        }

        std::vector<target_t> next;
        next.reserve(64);

        for (int i = 0; i < count; ++i) {
            auto actor = rpm_ptr(*actors_array + static_cast<uintptr_t>(i) * sizeof(uintptr_t));
            if (!actor) continue;
            if (local_pawn && *actor == *local_pawn) continue;

            auto mesh = rpm_ptr(*actor + offsets::MESH);
            if (!mesh) continue;
            dbg.mesh_count++;

            // team filter (same team = skip). if team read fails, just draw.
            if (local_team >= 0) {
                auto ps = rpm_ptr(*actor + offsets::PLAYER_STATE);
                if (ps) {
                    auto t = rpm<uint8_t>(*ps + offsets::TEAM_INDEX);
                    if (t && static_cast<int>(*t) == local_team) continue;
                }
            }

            // fortnite 1.8 skeleton: 66=head, 0=root on common builds. confirm if boxes look off.
            auto head_w = get_bone_world(*mesh, 66);
            auto base_w = get_bone_world(*mesh, 0);
            if (!head_w || !base_w) continue;
            dbg.bone_ok++;

            const float dist_m = (head_w->operator-(cam.location)).len() / 100.0f; // cm -> m
            if (dist_m < 0.5f || dist_m > cfg::max_esp_dist_m) continue;

            auto head_s = world_to_screen(*head_w, cam);
            auto base_s = world_to_screen(*base_w, cam);
            if (!head_s || !base_s) continue;
            dbg.w2s_ok++;

            next.push_back(target_t{*head_s, *base_s, dist_m});
        }

        dbg.targets = static_cast<int>(next.size());
        {
            std::lock_guard<std::mutex> lk(g_targets_mu);
            g_targets.swap(next);
        }
        {
            std::lock_guard<std::mutex> lk(g_dbg_mu);
            g_dbg = dbg;
        }
    }
}

static void aim_at(const vec3& screen) {
    const float cx = static_cast<float>(g_screen_w) * 0.5f;
    const float cy = static_cast<float>(g_screen_h) * 0.5f;
    float dx = screen.x - cx;
    float dy = screen.y - cy;

    const float smooth = std::max(1.0f, cfg::aim_smooth);
    dx /= smooth;
    dy /= smooth;

    // SendInput mouse move. fine for bot-lobby no-AC. for protected targets use a kernel mouse
    // injector or spoofed HID (defeats userland hooks; caught by kernel input-stack integrity checks).
    INPUT in{};
    in.type = INPUT_MOUSE;
    in.mi.dx = static_cast<LONG>(dx);
    in.mi.dy = static_cast<LONG>(dy);
    in.mi.dwFlags = MOUSEEVENTF_MOVE;
    SendInput(1, &in, sizeof(in));
}

static void draw_esp(HDC hdc) {
    std::vector<target_t> local;
    debug_t dbg;
    {
        std::lock_guard<std::mutex> lk(g_targets_mu);
        local = g_targets;
    }
    {
        std::lock_guard<std::mutex> lk(g_dbg_mu);
        dbg = g_dbg;
    }

    const int cx = g_screen_w / 2;
    const int cy = g_screen_h / 2;

    // status
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, RGB(180, 255, 180));
    wchar_t status[256];
    swprintf_s(status, L"og_fn 1.8 | esp:%s aim:%s | F1/F2 toggle  RMB aim  END exit",
        g_esp.load() ? L"on" : L"off",
        g_aim.load() ? L"on" : L"off");
    TextOutW(hdc, 10, 10, status, static_cast<int>(wcslen(status)));

    // debug overlay: tells you exactly which offset/chain is failing
    wchar_t dbg1[256];
    swprintf_s(dbg1, L"pid:%lu base:0x%llx uworld:0x%llx ok[u:%d l:%d lvl:%d cam:%d] fov:%.1f",
        g_pid,
        static_cast<unsigned long long>(g_base),
        static_cast<unsigned long long>(dbg.uworld),
        dbg.uworld_ok ? 1 : 0, dbg.local_ok ? 1 : 0, dbg.level_ok ? 1 : 0, dbg.cam_ok ? 1 : 0,
        dbg.cam_fov);
    TextOutW(hdc, 10, 28, dbg1, static_cast<int>(wcslen(dbg1)));

    wchar_t dbg2[256];
    swprintf_s(dbg2, L"actors:%d mesh:%d bone:%d w2s:%d targets:%d",
        dbg.actor_count, dbg.mesh_count, dbg.bone_ok, dbg.w2s_ok, dbg.targets);
    TextOutW(hdc, 10, 46, dbg2, static_cast<int>(wcslen(dbg2)));

    if (!g_esp.load() && !g_aim.load()) return;

    float best_fov = cfg::fov_radius_px;
    std::optional<vec3> best_head;

    HPEN pen_box  = CreatePen(PS_SOLID, 1, cfg::col_box);
    HPEN pen_line = CreatePen(PS_SOLID, 1, cfg::col_line);
    HGDIOBJ old_pen = SelectObject(hdc, pen_box);
    HGDIOBJ old_brush = SelectObject(hdc, GetStockObject(HOLLOW_BRUSH));
    SetTextColor(hdc, cfg::col_text);

    if (g_esp.load()) {
        for (const auto& t : local) {
            const float height = std::fabs(t.screen_base.y - t.screen_head.y);
            if (height < 4.0f || height > 2000.0f) continue;
            const float width  = height * 0.45f;
            const int left   = static_cast<int>(t.screen_head.x - width * 0.5f);
            const int top    = static_cast<int>(t.screen_head.y - height * 0.08f); // small head pad
            const int right  = static_cast<int>(t.screen_head.x + width * 0.5f);
            const int bottom = static_cast<int>(t.screen_base.y);

            SelectObject(hdc, pen_box);
            Rectangle(hdc, left, top, right, bottom);

            SelectObject(hdc, pen_line);
            MoveToEx(hdc, cx, g_screen_h, nullptr);
            LineTo(hdc, static_cast<int>(t.screen_head.x), bottom);

            wchar_t buf[64];
            swprintf_s(buf, L"%.0fm", t.dist_m);
            TextOutW(hdc, left, top - 15, buf, static_cast<int>(wcslen(buf)));

            const float dx = t.screen_head.x - static_cast<float>(cx);
            const float dy = t.screen_head.y - static_cast<float>(cy);
            const float fov = std::sqrt(dx * dx + dy * dy);
            if (fov < best_fov) {
                best_fov = fov;
                best_head = t.screen_head;
            }
        }
    } else {
        // aim still needs a pick even with esp off
        for (const auto& t : local) {
            const float dx = t.screen_head.x - static_cast<float>(cx);
            const float dy = t.screen_head.y - static_cast<float>(cy);
            const float fov = std::sqrt(dx * dx + dy * dy);
            if (fov < best_fov) {
                best_fov = fov;
                best_head = t.screen_head;
            }
        }
    }

    // fov circle
    SelectObject(hdc, pen_line);
    SelectObject(hdc, GetStockObject(HOLLOW_BRUSH));
    Ellipse(hdc,
        cx - static_cast<int>(cfg::fov_radius_px), cy - static_cast<int>(cfg::fov_radius_px),
        cx + static_cast<int>(cfg::fov_radius_px), cy + static_cast<int>(cfg::fov_radius_px));

    if (g_aim.load(std::memory_order_relaxed) && best_head && (GetAsyncKeyState(cfg::vk_aim) & 0x8000)) {
        aim_at(*best_head);
    }

    SelectObject(hdc, old_pen);
    SelectObject(hdc, old_brush);
    DeleteObject(pen_box);
    DeleteObject(pen_line);
}

static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_PAINT: {
        PAINTSTRUCT ps{};
        HDC hdc = BeginPaint(hwnd, &ps);

        RECT rc{};
        GetClientRect(hwnd, &rc);
        const int w = rc.right - rc.left;
        const int h = rc.bottom - rc.top;

        HDC mem = CreateCompatibleDC(hdc);
        HBITMAP bmp = CreateCompatibleBitmap(hdc, w, h);
        HGDIOBJ old = SelectObject(mem, bmp);

        // black is the transparency key
        HBRUSH bg = CreateSolidBrush(RGB(0, 0, 0));
        FillRect(mem, &rc, bg);
        DeleteObject(bg);

        draw_esp(mem);

        BitBlt(hdc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
        SelectObject(mem, old);
        DeleteObject(bmp);
        DeleteDC(mem);

        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_TIMER:
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
}

static HWND create_overlay() {
    // target the actual game window so the overlay matches it (windowed/borderless/fullscreen-windowed)
    HWND game = FindWindowW(nullptr, L"Fortnite  ");
    if (!game) game = FindWindowW(nullptr, L"Fortnite");
    RECT rc{};
    if (game) {
        GetClientRect(game, &rc);
        POINT tl{ 0, 0 };
        ClientToScreen(game, &tl);
        g_screen_w = rc.right - rc.left;
        g_screen_h = rc.bottom - rc.top;
        if (g_screen_w <= 0 || g_screen_h <= 0) { g_screen_w = GetSystemMetrics(SM_CXSCREEN); g_screen_h = GetSystemMetrics(SM_CYSCREEN); tl = {0,0}; }
        rc.left = tl.x; rc.top = tl.y; rc.right = tl.x + g_screen_w; rc.bottom = tl.y + g_screen_h;
    } else {
        g_screen_w = GetSystemMetrics(SM_CXSCREEN);
        g_screen_h = GetSystemMetrics(SM_CYSCREEN);
        rc = { 0, 0, g_screen_w, g_screen_h };
    }

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"og_fn_1_8_ovl";
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    if (!RegisterClassExW(&wc)) return nullptr;

    HWND hwnd = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
        wc.lpszClassName, L"",
        WS_POPUP,
        rc.left, rc.top, g_screen_w, g_screen_h,
        nullptr, nullptr, wc.hInstance, nullptr);
    if (!hwnd) return nullptr;

    // color-key transparency. simple and fine for no-AC bot lobbies.
    // note: anticheat screenshot capture (EAC/BE) can still grab layered windows on protected targets.
    SetLayeredWindowAttributes(hwnd, RGB(0, 0, 0), 0, LWA_COLORKEY);

    MARGINS m{ -1, -1, -1, -1 };
    DwmExtendFrameIntoClientArea(hwnd, &m);

    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);
    SetTimer(hwnd, 1, 16, nullptr); // ~60fps
    return hwnd;
}

int main() {
    SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);

    std::printf("[*] og_fn 1.8 external | esp+aim | bot-lobby/private build\n");
    std::printf("[*] waiting for FortniteClient-Win64-Shipping.exe...\n");

    // wait for game
    while (g_run.load()) {
        if (find_pid(L"FortniteClient-Win64-Shipping.exe") != 0) break;
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }

    // small delay so modules are mapped
    std::this_thread::sleep_for(std::chrono::seconds(2));

    if (!attach()) {
        std::fprintf(stderr, "[!] attach failed\n");
        return 1;
    }

    // resolve GWorld (hardcoded RVA first, then sig-scan fallback)
    if (auto rva = resolve_gworld_rva()) {
        g_gworld_rva = *rva;
        std::printf("[+] GWorld RVA = 0x%llx (base+RVA = 0x%llx)\n",
            static_cast<unsigned long long>(g_gworld_rva),
            static_cast<unsigned long long>(g_base + g_gworld_rva));
    } else {
        std::printf("[!] GWorld not resolved (hardcoded RVA bad + sig scan miss). ESP/aim will not draw.\n");
        std::printf("    -> dump your 1.8 GWorld RVA (UE4Dump/IDA) and set offsets::GWORLD.\n");
        g_gworld_rva = offsets::GWORLD; // still try; debug overlay will show the state
    }

    std::thread worker(update_loop);
    worker.detach();

    HWND hwnd = create_overlay();
    if (!hwnd) {
        std::fprintf(stderr, "[!] overlay creation failed: %lu\n", GetLastError());
        g_run = false;
        if (g_proc) CloseHandle(g_proc);
        return 1;
    }

    std::printf("[+] overlay up. F1 esp | F2 aim | hold RMB to aim | END exit\n");

    MSG msg{};
    while (g_run.load(std::memory_order_relaxed)) {
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) { g_run = false; break; }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        if (GetAsyncKeyState(cfg::vk_exit) & 1) {
            g_run = false;
            PostQuitMessage(0);
        }
        if (GetAsyncKeyState(cfg::vk_toggle_esp) & 1) {
            g_esp = !g_esp.load();
            std::printf("[*] esp %s\n", g_esp.load() ? "on" : "off");
        }
        if (GetAsyncKeyState(cfg::vk_toggle_aim) & 1) {
            g_aim = !g_aim.load();
            std::printf("[*] aim %s\n", g_aim.load() ? "on" : "off");
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    g_run = false;
    if (g_proc) CloseHandle(g_proc);
    std::printf("[*] bye\n");
    return 0;
}
