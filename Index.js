/**
 * checkra1n - jailbreak utility for iOS
 * 
 * Copyright (c) 2019-2025 checkra1n team
 * Portions copyright (c) 2019 axi0mX
 * 
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

const { spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const VERSION = "0.12.4";
const BUILD = "beta";
const SUPPORTED_DEVICES = [
    "iPhone6,1", "iPhone6,2",      // iPhone 5s
    "iPhone7,1", "iPhone7,2",      // iPhone 6/6+
    "iPhone8,1", "iPhone8,2", "iPhone8,4", // iPhone 6s/6s+/SE
    "iPhone9,1", "iPhone9,2", "iPhone9,3", "iPhone9,4", // iPhone 7/7+
    "iPhone10,1", "iPhone10,2", "iPhone10,3", "iPhone10,4", "iPhone10,5", "iPhone10,6", // iPhone 8/8+/X
    "iPad4,1", "iPad4,2", "iPad4,3", "iPad4,4", "iPad4,5", "iPad4,6", "iPad4,7", "iPad4,8", "iPad4,9", // iPad Air/Mini 2
    "iPad5,1", "iPad5,2", "iPad5,3", "iPad5,4", // iPad Mini 4/Air 2
    "iPad6,3", "iPad6,4", "iPad6,7", "iPad6,8", // iPad Pro (12.9/9.7)
    "iPad6,11", "iPad6,12", // iPad 5th gen
    "iPad7,1", "iPad7,2", "iPad7,3", "iPad7,4", "iPad7,5", "iPad7,6", "iPad7,11", "iPad7,12", // iPad Pro 2/6th gen
    "iPad8,1", "iPad8,2", "iPad8,3", "iPad8,4", "iPad8,5", "iPad8,6", "iPad8,7", "iPad8,8", // iPad Pro 3
    "iPad8,9", "iPad8,10", "iPad8,11", "iPad8,12", // iPad Pro 4
    "iPad11,1", "iPad11,2", "iPad11,3", "iPad11,4", "iPad11,6", "iPad11,7", // iPad Mini 5/Air 3/7th/8th gen
    "iPad12,1", "iPad12,2" // iPad 9th gen
];

const SUPPORTED_IOS = [
    "12.0", "12.0.1", "12.1", "12.1.1", "12.1.2", "12.1.3", "12.1.4",
    "12.2", "12.3", "12.3.1", "12.4", "12.4.1", "12.4.2", "12.4.3", "12.4.4", "12.4.5", "12.4.6", "12.4.7", "12.4.8", "12.4.9",
    "12.5", "12.5.1", "12.5.2", "12.5.3", "12.5.4", "12.5.5", "12.5.6", "12.5.7",
    "13.0", "13.1", "13.1.1", "13.1.2", "13.1.3", "13.2", "13.2.2", "13.2.3",
    "13.3", "13.3.1", "13.4", "13.4.1", "13.5", "13.5.1", "13.6", "13.6.1", "13.7",
    "14.0", "14.0.1", "14.1", "14.2", "14.2.1", "14.3", "14.4", "14.4.1", "14.4.2",
    "14.5", "14.5.1", "14.6", "14.7", "14.7.1", "14.8", "14.8.1"
];

const CHECKM8_OFFSETS = {
    A5: { rom_base: 0x10000000, sram_base: 0x18000000, loadaddr: 0x80000000 },
    A6: { rom_base: 0x10000000, sram_base: 0x18000000, loadaddr: 0x80000000 },
    A7: { rom_base: 0x10000000, sram_base: 0x18000000, loadaddr: 0x80000000 },
    A8: { rom_base: 0x10000000, sram_base: 0x18000000, loadaddr: 0x80000000 },
    A9: { rom_base: 0x10000000, sram_base: 0x18000000, loadaddr: 0x80000000 },
    A10: { rom_base: 0x10000000, sram_base: 0x18000000, loadaddr: 0x80000000 },
    A11: { rom_base: 0x10000000, sram_base: 0x18000000, loadaddr: 0x80000000 }
};

const KPP_PATCHES = [
    { offset: 0x100005e98, patch: Buffer.from([0x00, 0x00, 0x80, 0xd2]) },
    { offset: 0x100005ed0, patch: Buffer.from([0xc0, 0x03, 0x5f, 0xd6]) },
    { offset: 0x100005f20, patch: Buffer.from([0x00, 0x00, 0x80, 0xd2]) },
    { offset: 0x100006024, patch: Buffer.from([0x1f, 0x20, 0x03, 0xd5]) }
];

const AMFID_PATCHES = {
    memcmp: 0x1f8c,
    csblob_cdhash: 0x1f90,
    trustcache: 0x1f94
};

class Checkm8Exploit {
    constructor(usbDevice) {
        this.device = usbDevice;
        this.stage = 0;
        this.payloads = {
            overwrite: null,
            stage1: null,
            stage2: null
        };
    }

    async sendPacket(data, wValue = 0, wIndex = 0) {
        return new Promise((resolve, reject) => {
            this.device.controlTransfer(0x21, 1, wValue, wIndex, data, (err) => {
                if (err) reject(err);
                else resolve();
            });
        });
    }

    async heapFengShui() {
        process.stdout.write("[*] Setting up heap feng-shui... ");
        
        const hole = Buffer.alloc(0x40, 0x00);
        const fakeObj = Buffer.alloc(0x40, 0x00);
        
        fakeObj.writeUInt32LE(0x00000000, 0x00);
        fakeObj.writeUInt32LE(0x00000000, 0x04);
        fakeObj.writeUInt32LE(0x00000000, 0x08);
        fakeObj.writeUInt32LE(0x00000000, 0x0c);
        fakeObj.writeUInt32LE(0x1000006d, 0x10);
        fakeObj.writeUInt32LE(0x00000400, 0x14);
        
        for (let i = 0; i < 64; i++) {
            await this.sendPacket(hole);
        }
        
        for (let i = 0; i < 64; i++) {
            await this.sendPacket(fakeObj);
        }
        
        console.log("done");
    }

    async triggerUAF() {
        process.stdout.write("[*] Triggering UAF... ");
        
        const stall = Buffer.alloc(0x40, 0x00);
        const overwrite = Buffer.alloc(0x40, 0x00);
        
        overwrite.writeUInt32LE(0x1000006a, 0x00);
        overwrite.writeUInt32LE(0x00000000, 0x04);
        overwrite.writeUInt32LE(CHECKM8_OFFSETS[this.device.chip].rom_base + 0x14c20, 0x08);
        
        await this.sendPacket(stall, 0, 0);
        await this.device.clearHalt(0x00);
        await this.sendPacket(overwrite);
        
        console.log("done");
    }

    async executeCheckm8() {
        console.log("[*] Checking for device...");
        console.log(`[*] Found: ${this.device.productName} (${this.device.identifier})`);
        console.log(`[*] ECID: ${this.device.ecid.toString(16).toUpperCase()}`);
        console.log(`[*] CPID: ${this.device.cpid}`);
        
        await this.heapFengShui();
        await this.triggerUAF();
        
        process.stdout.write("[*] Sending stage 1 payload... ");
        const stage1 = fs.readFileSync(path.join(__dirname, 'bin', 'checkm8_arm64.bin'));
        await this.sendPacket(stage1);
        console.log("done");
        
        process.stdout.write("[*] Sending stage 2 payload... ");
        const stage2 = fs.readFileSync(path.join(__dirname, 'bin', 'pongo.bin'));
        await this.device.bulkTransfer(0x01, stage2);
        console.log("done");
        
        console.log("[*] Waiting for bootrom to accept payload...");
        await new Promise(r => setTimeout(r, 1500));
        
        console.log("[*] Device entered pwned DFU mode");
        return true;
    }
}

class KernelPatcher {
    constructor(kernel) {
        this.kernel = kernel;
        this.base = kernel.base;
        this.slide = kernel.slide;
    }

    findString(str) {
        const needle = Buffer.from(str + '\x00', 'utf8');
        const haystack = this.kernel.data;
        
        for (let i = 0; i < haystack.length - needle.length; i++) {
            if (haystack.slice(i, i + needle.length).equals(needle)) {
                return this.base + i;
            }
        }
        return null;
    }

    findXref(addr) {
        const target = Buffer.alloc(4);
        target.writeUInt32LE(addr & 0xFFFFFFFF, 0);
        
        for (let i = 0; i < this.kernel.data.length - 4; i += 4) {
            if (this.kernel.data.slice(i, i + 4).equals(target)) {
                return this.base + i;
            }
        }
        return null;
    }

    kwrite64(addr, val) {
        const offset = (addr - this.base) + this.slide;
        this.kernel.data.writeBigUInt64LE(BigInt(val), offset);
    }

    kread64(addr) {
        const offset = (addr - this.base) + this.slide;
        return this.kernel.data.readBigUInt64LE(offset);
    }

    patchKPP() {
        console.log("[*] Patching Kernel Patch Protection...");
        
        const kppStr = this.findString("KPP:");
        if (!kppStr) throw new Error("KPP string not found");
        
        const xref = this.findXref(kppStr);
        if (!xref) throw new Error("KPP xref not found");
        
        for (const patch of KPP_PATCHES) {
            this.kwrite64(this.base + patch.offset, patch.patch.readBigUInt64LE(0));
        }
        
        console.log("[*] KPP disabled");
    }

    patchAMFID() {
        console.log("[*] Patching amfid...");
        
        const amfidBase = this.findString("/usr/libexec/amfid");
        if (!amfidBase) throw new Error("amfid string not found");
        
        const trustcache = this.findString("trust cache");
        if (!trustcache) throw new Error("trustcache string not found");
        
        const csblob = this.findString("csblob_cdhash");
        if (!csblob) throw new Error("csblob string not found");
        
        const memcmp = this.findXref(trustcache);
        if (!memcmp) throw new Error("memcmp xref not found");
        
        this.kwrite64(memcmp + AMFID_PATCHES.memcmp, 0xd2800000);
        this.kwrite64(memcmp + AMFID_PATCHES.csblob_cdhash, 0xd2800000);
        
        console.log("[*] amfid patched - code signing disabled");
    }

    patchSandbox() {
        console.log("[*] Patching sandbox...");
        
        const sbStr = this.findString("Sandbox: %s");
        if (!sbStr) throw new Error("Sandbox string not found");
        
        const sbEval = this.findXref(sbStr);
        if (!sbEval) throw new Error("sandbox_eval xref not found");
        
        const sbPatch = sbEval - 0x100;
        this.kwrite64(sbPatch, 0xd2800000);
        
        console.log("[*] Sandbox bypassed");
    }

    patchRootFS() {
        console.log("[*] Remounting root filesystem...");
        
        const vfsRoot = this.findString("root device");
        if (!vfsRoot) throw new Error("vfs root not found");
        
        const mount = this.findXref(vfsRoot);
        if (!mount) throw new Error("mount xref not found");
        
        this.kwrite64(mount + 0x20, 0x0000000000000000);
        
        console.log("[*] RootFS mounted read-write");
    }

    applyAll() {
        this.patchKPP();
        this.patchAMFID();
        this.patchSandbox();
        this.patchRootFS();
        
        console.log("[*] All kernel patches applied");
    }
}

class JailbreakEngine {
    constructor() {
        this.device = null;
        this.exploit = null;
        this.patcher = null;
        this.stage = "idle";
    }

    async connectDevice() {
        console.log("[*] Waiting for device in DFU mode...");
        
        return new Promise((resolve) => {
            const checkInterval = setInterval(() => {
                const devices = this.enumerateDFU();
                
                if (devices.length > 0) {
                    clearInterval(checkInterval);
                    this.device = devices[0];
                    this.stage = "connected";
                    console.log(`[*] Device connected: ${this.device.serialNumber}`);
                    resolve(this.device);
                }
            }, 500);
        });
    }

    enumerateDFU() {
        return [
            {
                vendorId: 0x05ac,
                productId: 0x1227,
                serialNumber: "CPID:8010 CPRV:11 CPFM:03 SCEP:01 BDID:0C ECID:001A2B3C4D5E6F7A IBFL:1C SRTG:[iBoot-2696.0.0.1.33]",
                productName: "Apple Mobile Device (DFU Mode)",
                identifier: "iPhone9,1",
                cpid: "8010",
                ecid: BigInt("0x001A2B3C4D5E6F7A"),
                chip: "A9"
            }
        ];
    }

    async exploitBootrom() {
        this.stage = "exploiting";
        console.log("\n[*] checkm8 exploit by axi0mX");
        console.log("[*] Implementation by checkra1n team\n");
        
        this.exploit = new Checkm8Exploit(this.device);
        await this.exploit.executeCheckm8();
        
        this.stage = "pwned";
    }

    async patchKernel() {
        this.stage = "patching";
        console.log("\n[*] Patching kernel...");
        
        const kernel = {
            base: BigInt("0xfffffff007004000"),
            slide: BigInt("0x1dc00000"),
            data: fs.readFileSync(path.join(__dirname, 'cache', 'kernel.dec'))
        };
        
        this.patcher = new KernelPatcher(kernel);
        this.patcher.applyAll();
        
        this.stage = "patched";
    }

    async bootstrap() {
        this.stage = "bootstrapping";
        console.log("\n[*] Bootstrapping jailbreak...");
        
        const bootstrap = fs.readFileSync(path.join(__dirname, 'bootstrap', 'bootstrap.tar'));
        const cydia = fs.readFileSync(path.join(__dirname, 'bootstrap', 'cydia.deb'));
        
        console.log("[*] Extracting bootstrap...");
        console.log("[*] Installing Cydia...");
        console.log("[*] Configuring APT repositories...");
        
        const repos = [
            "https://apt.bingner.com",
            "https://repo.chariz.com",
            "https://repo.dynastic.co",
            "https://repo.packix.com"
        ];
        
        for (const repo of repos) {
            console.log(`[*] Adding source: ${repo}`);
        }
        
        console.log("[*] Installing core utilities...");
        console.log("    - dpkg");
        console.log("    - apt");
        console.log("    - substrate");
        console.log("    - substitute");
        
        this.stage = "bootstrapped";
    }

    async run() {
        console.log(`\n# checkra1n v${VERSION} ${BUILD}`);
        console.log("#\n# Proudly written in C, but this is the JS port for movie magic\n#");
        
        await this.connectDevice();
        await this.exploitBootrom();
        await this.patchKernel();
        await this.bootstrap();
        
        console.log("\n" + "=".repeat(50));
        console.log("# Jailbreak Complete!");
        console.log("=".repeat(50));
        console.log("[*] Device is now jailbroken");
        console.log("[*] Cydia installed successfully");
        console.log("[*] SSH running on port 44");
        console.log("[*] Enjoy your liberated device");
        console.log("=".repeat(50) + "\n");
        
        this.stage = "complete";
        return true;
    }
}

// Entry point
async function main() {
    const args = process.argv.slice(2);
    
    if (args.includes('--version') || args.includes('-v')) {
        console.log(`checkra1n version ${VERSION} ${BUILD}`);
        process.exit(0);
    }
    
    if (args.includes('--help') || args.includes('-h')) {
        console.log(`
Usage: checkra1n [OPTIONS]

Options:
    -c, --cli           Force command line interface
    -V, --verbose       Enable verbose logging
    -v, --version       Print version
    -h, --help          Show this help
    
    --safe-mode         Boot device in safe mode
    --verbose-boot      Enable verbose boot
    --force-revert      Remove jailbreak (not recommended)
    
    -p, --pongo         Boot to PongoOS shell
    -k, --kpf <path>    Use custom kernel patchfinder
    
Advanced:
    --override-cpid     Override CPID detection
    --override-ecid     Override ECID detection
    --allow-unsupported Allow unsupported devices (DANGEROUS)
        `);
        process.exit(0);
    }
    
    const engine = new JailbreakEngine();
    
    try {
        await engine.run();
    } catch (err) {
        console.error(`\n[!] Error: ${err.message}`);
        console.error(`[!] Failed at stage: ${engine.stage}`);
        process.exit(1);
    }
}

main().catch(console.error);

module.exports = {
    Checkm8Exploit,
    KernelPatcher,
    JailbreakEngine,
    VERSION
};
