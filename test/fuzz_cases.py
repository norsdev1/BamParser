# Rastgele bozulmuş exe'ler üretir (başlık, bölüm tablosu, import tablosu, rastgele yazılar).
import os, random, struct, sys
out, n = sys.argv[1], int(sys.argv[2])
bases = [open(p, "rb").read() for p in sys.argv[3:]]
words = [b"aimbot", b"kdmapper", b"OpenProcess", b"ReadProcessMemory", b"FiveM_GTAProcess.exe", b"VirtualAllocEx", b"WriteProcessMemory",
         b"LoadLibraryA", b"CreateRemoteThread", b"eulen", b"esp box", b"wevtutil cl ", b"reg delete bam", b"\\bam\\UserSettings", b"RegDeleteKey",
         b"Dear ImGui", b"GTA5.exe", b"spoof", b"SMBIOS", b"MachineGuid", b"del \\Prefetch", b"_MEIPASS", b"KoiVM", b"clicker", b"no-recoil", b"cmd /c del ", b"ping 127.0.0.1 > nul & del ", b"Cheat Engine", b"dbk64",
         b"SetWindowDisplayAffinity", b"UpdateLayeredWindow", b"Local Storage\\leveldb", b"dQw4w9WgXcQ:", b"This program cannot be run in DOS mode", b"ntoskrnl.exe"]
os.makedirs(out, exist_ok=True)
rnd = random.Random(int(os.environ.get("SEED", "1234")))
for i in range(n):
    d = bytearray(rnd.choice(bases))
    nt = struct.unpack_from("<I", d, 0x3C)[0]
    hot = list(range(0, min(len(d), nt + 0x400)))   # başlık + bölüm tablosu
    for _ in range(rnd.randint(1, 12)):
        pos = rnd.choice(hot) if rnd.random() < 0.8 else rnd.randrange(len(d))
        d[pos] = rnd.getrandbits(8)
    if rnd.random() < 0.3:   # 32-bit alanlara uç değerler
        pos = rnd.choice(hot) & ~3
        struct.pack_into("<I", d, min(pos, len(d) - 4), rnd.choice([0, 0xFFFFFFFF, 0x7FFFFFFF, 0x80000000, len(d), len(d) - 1, 0x1000]))
    if rnd.random() < 0.2: d = d[: rnd.randrange(64, len(d))]
    for _ in range(rnd.randint(0, 4)):
        s = rnd.choice(words)
        if rnd.random() < 0.5: s = s.decode().encode("utf-16-le")
        d += b"\0" + s
    open(os.path.join(out, f"f{i:05d}.bin"), "wb").write(d)
