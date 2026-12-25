use anyhow::{ensure, Context, Result};
use clap::{Parser, Subcommand};
use sha2::{Digest, Sha256};
use skyward_config::ramdisk as paths;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

mod avb;
mod described;

use skyward_bootimg::{BootImage, Ramdisk, VendorBootImage};

/// Builds Skyward recovery images from a device's own stock images.
#[derive(Parser)]
#[command(name = "skyward-pack")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print an image's header and the files in its ramdisk.
    List { image: PathBuf },
    /// Write one ramdisk file to stdout.
    Cat { image: PathBuf, path: String },
    /// Unpack and pack an image's ramdisk unchanged, to check that a rebuilt
    /// archive keeps every entry.
    Repack { image: PathBuf, out: PathBuf },
    /// Join a kernel and another image's ramdisk into one boot image.
    Boot {
        /// Image holding the kernel (the device's boot partition).
        #[arg(long)]
        kernel: PathBuf,
        /// Image holding the ramdisk.
        #[arg(long)]
        ramdisk: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Build a Skyward recovery image on top of the device's stock recovery
    /// partition, or of its vendor_boot partition on devices that have no
    /// standalone recovery: the stock init, adbd, SELinux policy and
    /// libraries stay, the recovery service becomes Skyward. The image fills
    /// the whole partition and ends in an unsigned AVB footer of its own.
    Recovery {
        /// The device's stock recovery image: the whole partition, as the
        /// phone or a full update package holds it, ending in its AVB footer.
        #[arg(long)]
        stock: PathBuf,
        /// Skyward built for the device (aarch64-linux-android).
        #[arg(long)]
        binary: PathBuf,
        /// The first program of a system installed beside the installed
        /// one, skyward-system-init built for the device and linked
        /// statically.
        #[arg(long)]
        system_init: PathBuf,
        /// The device configuration, devices/<codename>.toml.
        #[arg(long)]
        config: PathBuf,
        /// The UI typeface.
        #[arg(long)]
        font: PathBuf,
        /// The terminal's monospaced typeface.
        #[arg(long)]
        mono: PathBuf,
        /// The monospaced typeface's licence, which goes with it.
        #[arg(long)]
        mono_license: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Print each vendor ramdisk fragment's entries, name and size, of a
    /// stock image, to see what a device's own ramdisk carries.
    Ramdisk {
        /// The stock image to look into.
        #[clap(long)]
        stock: PathBuf,
    },
    /// Print the stock build a device's recovery is made on, as lines of
    /// name=value: its version, where its full update package is, the
    /// partition the recovery lives in, and that partition's SHA-256 in the
    /// package. Given somewhere to write it, also take that partition out of
    /// the package on its server, reading only what the partition takes, and
    /// write it there, checking its SHA-256 against the one the configuration
    /// names once that has been recorded.
    Stock {
        /// The device configuration, devices/<codename>.toml.
        #[arg(long)]
        config: PathBuf,
        /// Where to write the stock recovery image.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Take what a device's own partitions say of the programs they carry
    /// out of its stock build's full update package on its server: the
    /// init scripts, the service descriptions, the accounts and the build
    /// properties of each partition that carries such programs, written
    /// under `out` as the partition and then the path in it. Only the
    /// parts of the package that hold these files are downloaded, each
    /// checked against the package's own sum of it.
    Described {
        /// The device configuration, devices/<codename>.toml.
        #[arg(long)]
        config: PathBuf,
        /// A partition to take them out of; vendor, odm and system_ext
        /// when none is named.
        #[arg(long = "partition")]
        partitions: Vec<String>,
        /// The folder to write the files under, which is not there yet.
        #[arg(long)]
        out: PathBuf,
    },
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::List { image } => list(&image),
        Cmd::Cat { image, path } => {
            let rd = ramdisk_of(&image)?;
            let e = rd.find(&path).with_context(|| format!("{path} is not in the ramdisk"))?;
            std::io::stdout().write_all(&e.data)?;
            Ok(())
        }
        Cmd::Repack { image, out } => {
            let mut img = BootImage::read(&image)?;
            img.ramdisk = Ramdisk::decode(&img.ramdisk)?.encode()?;
            write(&out, &img, &img.to_bytes()?)
        }
        Cmd::Boot { kernel, ramdisk, out } => {
            let mut img = BootImage::read(&ramdisk)?;
            img.kernel = BootImage::read(&kernel)?.kernel;
            write(&out, &img, &img.to_bytes()?)
        }
        Cmd::Recovery { stock, binary, system_init, config, font, mono, mono_license, out } => {
            let bytes = std::fs::read(&stock).with_context(|| format!("read {}", stock.display()))?;
            let size = partition_size(&stock)?;
            // The bootloader holds the rollback index of each partition
            // against the one stored on the phone: the stock image set the bar
            // the built one has to keep up with, as an index below it is
            // refused as a rollback even unlocked.
            let rollback_index = avb::stock_rollback_index(&bytes)
                .with_context(|| format!("{} has no vbmeta image the rollback index is read of", stock.display()))?;
            let cfg = skyward_config::DeviceConfig::load(&config)?;
            let partition = cfg.stock.as_ref().map(|s| s.partition.as_str()).unwrap_or(RECOVERY);
            let read = |p: &PathBuf| std::fs::read(p).with_context(|| format!("read {}", p.display()));
            let build = |rd: &mut Ramdisk| skywardize(rd, &read, &binary, &system_init, &config, &font, &mono, &mono_license, cfg.wlan.as_ref().and_then(|w| w.power.clone()).as_deref());
            if bytes.starts_with(b"VNDRBOOT") {
                let mut img = VendorBootImage::parse(&bytes).with_context(|| format!("read {}", stock.display()))?;
                let fragments = img.fragments()?;
                let types = img.fragment_types()?;
                // The Skyward files live where the stock recovery's own
                // ramdisk stood: the fragment its table names `recovery`
                // (type 2) where the stock keeps one apart, else the first
                // holding a recovery binary, else the one a port before this
                // built on, which carries the config. Every other fragment
                // sheds what the stock recovery had that Skyward replaces,
                // for the whole vendor ramdisk to keep within the partition.
                let mut chosen: Option<(usize, Ramdisk)> = None;
                for (i, fragment) in fragments.iter().enumerate() {
                    let Ok(rd) = Ramdisk::decode(fragment) else { continue };
                    if rd.find(paths::CONFIG).is_some() {
                        chosen = Some((i, rd));
                        break;
                    }
                    if rd.find(paths::RECOVERY).is_none() {
                        continue;
                    }
                    if chosen.is_none() {
                        chosen = Some((i, rd));
                    }
                }
                if let Some((i, _)) = chosen.as_ref() {
                    if let Some(recovery) = types.iter().position(|&t| t == 2) {
                        if *i != recovery && let Ok(rd) = Ramdisk::decode(&fragments[recovery]) {
                            chosen = Some((recovery, rd));
                        }
                    }
                }
                let chosen_index = chosen.as_ref().map(|&(i, _)| i);
                let mut rebuilt_fragment = None;
                for (i, fragment) in fragments.iter().enumerate() {
                    let Ok(mut rd) = Ramdisk::decode(fragment) else { continue };
                    if Some(i) == chosen_index {
                        let (_, mut rd) = chosen.take().unwrap();
                        refuse_custom(&rd, &stock)?;
                        build(&mut rd)?;
                        rebuilt_fragment = Some((i, rd.encode()?));
                    } else {
                        let kept = rd.entries.len();
                        strip_stock_recovery(&mut rd);
                        if rd.entries.len() != kept {
                            img.set_fragment(i, rd.encode()?)?;
                        }
                    }
                }
                let (index, encoded) = rebuilt_fragment.with_context(|| format!("{} has no vendor ramdisk fragment holding {}", stock.display(), paths::RECOVERY))?;
                img.set_fragment(index, encoded.clone())?;
                let rebuilt = img.to_bytes()?;
                let whole = avb::footed(&rebuilt, partition, size, &Sha256::digest(&rebuilt), rollback_index)?;
                std::fs::write(&out, &whole).with_context(|| format!("write {}", out.display()))?;
                println!(
                    "wrote {} (fragment {index} rebuilt, {} bytes ramdisk, {} bytes in all, {partition} partition)",
                    out.display(),
                    encoded.len(),
                    whole.len()
                );
                Ok(())
            } else {
                let mut img = BootImage::parse(&bytes).with_context(|| format!("read {}", stock.display()))?;
                let mut rd = Ramdisk::decode(&img.ramdisk)?;
                refuse_custom(&rd, &stock)?;
                build(&mut rd)?;
                img.ramdisk = rd.encode()?;
                let rebuilt = img.to_bytes()?;
                let whole = avb::footed(&rebuilt, partition, size, &Sha256::digest(&rebuilt), rollback_index)?;
                std::fs::write(&out, &whole).with_context(|| format!("write {}", out.display()))?;
                println!(
                    "wrote {} ({} bytes kernel, {} bytes ramdisk, {} bytes in all, {partition} partition)",
                    out.display(),
                    img.kernel.len(),
                    img.ramdisk.len(),
                    whole.len()
                );
                Ok(())
            }
        }
        Cmd::Ramdisk { stock } => {
            let image = VendorBootImage::read(&stock)?;
            for (index, fragment) in image.fragments()?.iter().enumerate() {
                let rd = Ramdisk::decode(fragment)?;
                let mut entries: Vec<_> = rd.entries.iter().map(|e| (e.name.clone(), e.data.len())).collect();
                entries.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
                println!("fragment {index}: {} entries, {} bytes", entries.len(), fragment.len());
                for (name, size) in entries.iter() {
                    println!("  {size:>10} {name}");
                }
            }
            Ok(())
        }
        Cmd::Stock { config, out } => {
            let stock = skyward_config::DeviceConfig::load(&config)?.stock.with_context(|| format!("{} names no stock build", config.display()))?;
            println!(
                "version={}\npackage={}\npartition={}\nrecovery={}",
                stock.version,
                stock.package,
                stock.partition,
                stock.recovery.as_deref().unwrap_or("")
            );
            match out {
                Some(out) => take_stock_image(&stock, &out),
                None => Ok(()),
            }
        }
        Cmd::Described { config, partitions, out } => {
            let stock = skyward_config::DeviceConfig::load(&config)?.stock.with_context(|| format!("{} names no stock build", config.display()))?;
            let partitions = if partitions.is_empty() { skyward_programs::phone::PARTITIONS.map(str::to_string).to_vec() } else { partitions };
            described::take(&stock.package, &partitions, &out)
        }
    }
}

/// The partition a recovery is made on, as a full update package names it,
/// when the device configuration does not name one.
const RECOVERY: &str = "recovery";

/// The ramdisk of an image that is either a `boot`/`recovery` image or a
/// `vendor_boot` image, which is told by its `VNDRBOOT` signature. A version 4
/// vendor boot image carries several independently compressed cpio fragments
/// that the kernel unpacks one after another over the same root, so they are
/// decoded one by one and merged in table order.
fn ramdisk_of(image: &Path) -> Result<Ramdisk> {
    let bytes = std::fs::read(image).with_context(|| format!("read {}", image.display()))?;
    if bytes.starts_with(b"VNDRBOOT") {
        let img = VendorBootImage::parse(&bytes).with_context(|| format!("read {}", image.display()))?;
        let mut merged = Ramdisk { entries: Vec::new() };
        for fragment in img.fragments()? {
            if let Ok(rd) = Ramdisk::decode(&fragment) {
                merge_entries(&mut merged, rd);
            }
        }
        ensure!(!merged.entries.is_empty(), "{} has no readable vendor ramdisk", image.display());
        Ok(merged)
    } else {
        Ramdisk::decode(&BootImage::parse(&bytes).with_context(|| format!("read {}", image.display()))?.ramdisk)
    }
}

/// Later fragments override files of the same name from earlier ones, as the
/// kernel's initramfs unpacker does when it reads them in order.
fn merge_entries(into: &mut Ramdisk, next: Ramdisk) {
    for entry in next.entries {
        if let Some(at) = into.entries.iter().position(|e| e.name == entry.name) {
            into.entries[at] = entry;
        } else {
            into.entries.push(entry);
        }
    }
}

/// A stock ramdisk has no third-party tree; refuse to build on top of another
/// custom recovery, whichever partition it came from.
fn refuse_custom(rd: &Ramdisk, stock: &Path) -> Result<()> {
    if let Some(e) = rd.entries.iter().find(|e| e.name == "FFiles" || e.name.starts_with("twres")) {
        anyhow::bail!("{} holds {}, which is not a stock recovery", stock.display(), e.name);
    }
    Ok(())
}

/// Put Skyward into `rd`, replacing the stock recovery service and adding the
/// programs, properties and init rules it needs.
#[allow(clippy::too_many_arguments)]
/// What a fragment of the stock vendor ramdisk that the build does not
/// rebuild holds of the stock recovery, whole: its screens' pictures and
/// the programs that its own recovery ran. Skyward replaces all of them,
/// and they stand in the way of the built image's fitting its partition.
fn strip_stock_recovery(rd: &mut Ramdisk) {
    rd.entries.retain(|e| {
        !e.name.starts_with("res/images/")
            && e.name != paths::RECOVERY
            && e.name != "system/bin/fastbootd"
            && e.name != "system/bin/update_engine_sideload"
    });
}

fn skywardize(
    rd: &mut Ramdisk,
    read: &impl Fn(&PathBuf) -> Result<Vec<u8>>,
    binary: &PathBuf,
    system_init: &PathBuf,
    config: &PathBuf,
    font: &PathBuf,
    mono: &PathBuf,
    mono_license: &PathBuf,
    wlan_power: Option<&str>,
) -> Result<()> {
    // The stock recovery's own screens hold megabytes of its own pictures
    // that Skyward's pages take the place of; they are of no use here.
    rd.entries.retain(|e| !e.name.starts_with("res/images/"));
    // Where the stock keeps its recovery ramdisk in a fragment of its own,
    // the binary stands in the platform's fragment instead: it is made anew
    // here where it is missing.
    match rd.find(paths::RECOVERY) {
        Some(_) => rd.replace(paths::RECOVERY, read(binary)?)?,
        None => rd.add(paths::RECOVERY, 0o755, read(binary)?)?,
    }
    // Install scripts look for the commands a stock recovery lacks
    // among its programs, and its unzip there too, a link to ziptool
    // until it points here; the recovery binary is each of them.
    let (_, recovery) = paths::RECOVERY.rsplit_once('/').expect("the recovery binary is in a folder");
    for command in paths::COMMANDS {
        rd.link(command, recovery)?;
    }
    // When rebuilding on top of an earlier Skyward image, drop the files it
    // shipped before adding this version's, so nothing is duplicated and a
    // previous port's system-init (`skyward/snapshot`) does not linger.
    for old in [
        paths::SYSTEM_INIT,
        paths::CONFIG,
        paths::FONT,
        paths::MONO,
        paths::MONO_LICENSE,
        "skyward/snapshot",
    ] {
        rd.remove(old);
    }
    rd.add(paths::SYSTEM_INIT, 0o755, read(system_init)?)?;
    rd.add(paths::CONFIG, 0o644, read(config)?)?;
    rd.add(paths::FONT, 0o644, read(font)?)?;
    rd.add(paths::MONO, 0o644, read(mono)?)?;
    rd.add(paths::MONO_LICENSE, 0o644, read(mono_license)?)?;
    // A stock ramdisk may run logd without any scheduling profiles,
    // and logd stops as soon as it cannot find the one it asks for.
    if rd.find(paths::TASK_PROFILES).is_none() {
        rd.add(paths::TASK_PROFILES, 0o644, TASK_PROFILES.to_vec())?;
    }
    rd.remove(paths::MTP_RC);
    rd.add(paths::MTP_RC, 0o644, MTP_RC.to_vec())?;
    // A device brings its WLAN chip up with a script of its own, where its
    // config names one ([wlan].power says where the recovery keeps it): a
    // file of the same name beside the config goes into the ramdisk in its
    // place, so a port's script is built in with the config that names it.
    if let Some(power) = wlan_power
        && let name = power.rsplit('/').next().unwrap_or(power)
        && let Some(found) = config.parent().map(|dir| dir.join(name)).filter(|file| file.is_file())
    {
        let at = format!("skyward/{name}");
        match rd.find(&at) {
            Some(_) => rd.replace(&at, read(&found)?)?,
            None => rd.add(&at, 0o755, read(&found)?)?,
        }
    }
    // A port brings more files of its own than a WLAN script: a folder
    // named after the config (`dali.toml` beside `dali.d`) goes into the
    // ramdisk whole. An `.rc` goes where init reads the recovery's service
    // descriptions from; the rest goes into `skyward` as an executable, so
    // the device's own services, scripts and helpers travel with the image.
    let extras = config
        .parent()
        .map(|dir| dir.join(format!("{}.d", config.file_stem().unwrap_or_default().to_string_lossy())))
        .filter(|dir| dir.is_dir());
    if let Some(dir) = extras {
        let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)?
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.is_file())
            .collect();
        files.sort();
        for file in files {
            let name = file.file_name().unwrap_or_default().to_string_lossy().to_string();
            let (at, mode) = if name.ends_with(".rc") {
                (format!("system/etc/init/{name}"), 0o644)
            } else {
                (format!("skyward/{name}"), 0o755)
            };
            match rd.find(&at) {
                Some(_) => rd.replace(&at, read(&file)?)?,
                None => rd.add(&at, mode, read(&file)?)?,
            }
        }
    }
    // On an unlocked device adbd keeps root when ro.secure is 0 and
    // lets any computer in without authorization when ro.adb.secure is
    // 0; init lets a later line of a property file override an earlier
    // one. update_engine refuses a package built before the recovery
    // itself unless both of the last two are set; the recovery checks
    // packages against the installed system instead.
    let stock_props = &rd
        .find(paths::PROP_DEFAULT)
        .with_context(|| format!("{} is not in the ramdisk", paths::PROP_DEFAULT))?
        .data;
    let mut props = without(stock_props, &BUILD_VERSION);
    props.extend_from_slice(b"\nro.secure=0\nro.adb.secure=0\nro.debuggable=1\nro.ota.allow_downgrade=true\n");
    rd.replace(paths::PROP_DEFAULT, props)?;
    Ok(())
}

/// Take the partition the recovery is made on (`recovery`, or `vendor_boot`
/// where the device has no standalone recovery) out of the stock build's full
/// update package on its server, reading only what that partition takes of it,
/// and write it to `out`. Its SHA-256 is checked against the one the
/// configuration names once that has been recorded.
fn take_stock_image(stock: &skyward_config::Stock, out: &Path) -> Result<()> {
    let partition = stock.partition.as_str();
    let parent = out.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent).with_context(|| format!("make {}", parent.display()))?;
    // Taken out beside where it goes, so it is moved there whole.
    let work = tempfile::Builder::new().prefix(".stock").tempdir_in(parent).with_context(|| format!("make a folder in {}", parent.display()))?;
    let payload = unpayload::Payload::open_url(&stock.package).with_context(|| format!("open {}", stock.package))?;
    let options = unpayload::ExtractOptions { output_dir: work.path().to_path_buf(), partitions: vec![partition.into()], ..Default::default() };
    let report = |event: unpayload::Event<'_>| match event {
        unpayload::Event::Started { partitions } => {
            for (name, bytes) in partitions {
                println!("taking {name} out of the package: {bytes} bytes");
            }
        }
        unpayload::Event::Extracted(image) => println!("took {} out: {} bytes", image.partition, image.size),
        unpayload::Event::Progress { .. } => {}
    };
    let taken = payload.extract(&options, &report).with_context(|| format!("take {partition} out of {}", stock.package))?;
    let image = taken.iter().find(|i| i.partition == partition).with_context(|| format!("{} holds no {partition} partition", stock.package))?;
    let sum = hex::encode(image.sha256.as_deref().context("the package's own sum of the image was not checked")?);
    match &stock.recovery {
        Some(expected) => {
            ensure!(sum == *expected, "the {partition} partition in {} has the SHA-256 {sum}, where the configuration names {expected}", stock.package);
        }
        None => println!("record this in [stock] recovery of the device file: {sum}"),
    }
    std::fs::rename(&image.path, out).with_context(|| format!("move {} to {}", image.path.display(), out.display()))?;
    println!("wrote {} ({} bytes)", out.display(), image.size);
    Ok(())
}

/// The size of the partition `stock` fills: all of it, as the phone and a
/// full update package hold it, which its AVB footer ends.
fn partition_size(stock: &Path) -> Result<usize> {
    let mut file = File::open(stock).with_context(|| format!("open {}", stock.display()))?;
    let size = file.metadata().with_context(|| format!("stat {}", stock.display()))?.len();
    let mut magic = [0u8; 4];
    if size >= 64 {
        file.seek(SeekFrom::Start(size - 64)).with_context(|| format!("seek in {}", stock.display()))?;
        file.read_exact(&mut magic).with_context(|| format!("read {}", stock.display()))?;
    }
    ensure!(
        &magic == b"AVBf",
        "{} does not end in an AVB footer; give the whole recovery partition, as the phone or a full update package holds it",
        stock.display()
    );
    Ok(usize::try_from(size)?)
}

/// What a recovery image says about the build it is: the version and patch
/// levels of its own ramdisk's system and vendor partition, which are older
/// than those installed beside it whenever the phone has taken an update.
/// The phone's secure services read these to tell the secure world which
/// build is running, and keys the installed system made are refused when
/// they say the wrong one, so they are left out here for the recovery to
/// fill in from the installed system once it has that mounted.
const BUILD_VERSION: [&str; 3] = ["ro.build.version.release", "ro.build.version.security_patch", "ro.vendor.build.security_patch"];

/// The scheduling profiles a recovery's programs look up by name. A
/// recovery's cgroup setup mounts no controllers, so of all a system's
/// profiles do, only the timer slack applies here.
const TASK_PROFILES: &[u8] = include_bytes!("task_profiles.json");

/// The init rules that give the USB port file transfer, beside adb or
/// alone, which a stock recovery does not offer.
const MTP_RC: &[u8] = include_bytes!("mtp.rc");

/// A property file without the lines that set any of `names`.
fn without(props: &[u8], names: &[&str]) -> Vec<u8> {
    let mut out = Vec::with_capacity(props.len());
    for line in props.split_inclusive(|b| *b == b'\n') {
        let key = line.split(|b| *b == b'=').next().unwrap_or_default();
        if !names.iter().any(|n| n.as_bytes() == key) {
            out.extend_from_slice(line);
        }
    }
    out
}

/// Write `bytes`, the image `img` makes, to `out`.
fn write(out: &Path, img: &BootImage, bytes: &[u8]) -> Result<()> {
    std::fs::write(out, bytes).with_context(|| format!("write {}", out.display()))?;
    println!(
        "wrote {} ({} bytes kernel, {} bytes ramdisk, {} bytes in all)",
        out.display(),
        img.kernel.len(),
        img.ramdisk.len(),
        bytes.len()
    );
    Ok(())
}

fn list(image: &Path) -> Result<()> {
    let rd = ramdisk_of(image)?;
    let bytes = std::fs::read(image).with_context(|| format!("read {}", image.display()))?;
    if bytes.starts_with(b"VNDRBOOT") {
        let img = VendorBootImage::parse(&bytes)?;
        println!(
            "vendor_boot header v{}  vendor ramdisk {} bytes in {} fragment(s)  DTB {} bytes",
            img.header.header_version(),
            img.vendor_ramdisk.len(),
            img.fragments()?.len(),
            img.dtb.len()
        );
    } else {
        let img = BootImage::parse(&bytes)?;
        println!(
            "header v{}  kernel {} bytes  ramdisk {} bytes  {:?}",
            img.header.header_version(),
            img.kernel.len(),
            img.ramdisk.len(),
            img.header.osversionpatch
        );
    }
    for e in &rd.entries {
        println!("{:06o} {:>5}:{:<5} {:>10}  {}", e.mode, e.uid, e.gid, e.data.len(), e.name);
    }
    println!("{} entries", rd.entries.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lines_that_set_a_name_are_the_only_ones_left_out() {
        let props = b"ro.build.id=TQ\nro.build.version.release=13\nro.build.version.release_or_codename=13\nro.product.name=ishtar\n\
ro.vendor.build.security_patch=2026-10-01\nro.vendor.build.security_patch_level=1\n";
        let out = without(props, &BUILD_VERSION);
        let text = String::from_utf8(out).expect("property files are text");
        assert!(!text.contains("ro.build.version.release=13"));
        assert!(!text.contains("ro.vendor.build.security_patch=2026-10-01"), "the vendor partition's patch level is left out too");
        assert!(text.contains("ro.build.version.release_or_codename=13"), "a longer name is left alone");
        assert!(text.contains("ro.vendor.build.security_patch_level=1"), "a longer name is left alone");
        assert!(text.contains("ro.build.id=TQ") && text.contains("ro.product.name=ishtar"));
    }

    #[test]
    fn the_profiles_name_all_the_recovery_asks_for() {
        let profiles: serde_json::Value = serde_json::from_slice(TASK_PROFILES).expect("the profiles are JSON");
        let names = |key: &str| -> Vec<String> {
            profiles[key].as_array().expect("a list").iter().map(|p| p["Name"].as_str().expect("a name").to_string()).collect()
        };
        let (plain, aggregate) = (names("Profiles"), names("AggregateProfiles"));
        // What libprocessgroup asks for when a program sets its scheduling
        // policy, and what the recovery's own init scripts give logd.
        let asked = [
            "SCHED_SP_DEFAULT",
            "SCHED_SP_BACKGROUND",
            "SCHED_SP_FOREGROUND",
            "SCHED_SP_TOP_APP",
            "SCHED_SP_SYSTEM",
            "SCHED_SP_RT_APP",
            "CPUSET_SP_DEFAULT",
            "CPUSET_SP_BACKGROUND",
            "CPUSET_SP_FOREGROUND",
            "CPUSET_SP_TOP_APP",
            "CPUSET_SP_SYSTEM",
            "CPUSET_SP_RESTRICTED",
            "BlkIOBackground",
            "BlkIOForeground",
            "ServiceCapacityLow",
        ];
        for name in asked {
            assert!(plain.iter().chain(&aggregate).any(|n| n == name), "{name} is missing");
        }
        for a in profiles["AggregateProfiles"].as_array().expect("a list") {
            for part in a["Profiles"].as_array().expect("a list") {
                let part = part.as_str().expect("a name");
                assert!(plain.iter().any(|n| n == part), "{} is made of {part}, which is not a profile", a["Name"]);
            }
        }
    }

    #[test]
    fn the_partition_is_as_large_as_a_stock_image_ending_in_its_footer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("recovery.img");
        let mut whole = vec![0u8; 8192];
        whole[8192 - 64..8192 - 60].copy_from_slice(b"AVBf");
        std::fs::write(&path, &whole).unwrap();
        assert_eq!(partition_size(&path).unwrap(), 8192);
        std::fs::write(&path, &whole[..8000]).unwrap();
        assert!(partition_size(&path).is_err(), "an image cut short of its partition's end");
        std::fs::write(&path, b"AVBf").unwrap();
        assert!(partition_size(&path).is_err(), "too short to end in a footer");
    }

    #[test]
    fn a_file_without_a_last_newline_keeps_its_last_line() {
        let out = without(b"a=1\nro.build.version.release=13", &BUILD_VERSION);
        assert_eq!(out, b"a=1\n");
        let kept = without(b"a=1\nb=2", &BUILD_VERSION);
        assert_eq!(kept, b"a=1\nb=2");
    }

    /// A vendor_boot-based device has no standalone recovery partition; the
    /// stock ramdisk in vendor_boot is rebuilt with Skyward and the finished
    /// partition is given a vendor_boot AVB footer carrying the stock
    /// rollback index.
    #[test]
    fn a_vendor_boot_partition_is_rebuilt_with_skyward_and_its_avb_footer() {
        use abootimg_oxide::{VendorHeader, VendorHeaderV4};

        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        for name in ["binary", "system-init", "config.toml", "font.ttf", "mono.ttf", "mono-license.txt"] {
            std::fs::write(at(name), format!("contents of {name}")).unwrap();
        }
        let read = |p: &PathBuf| std::fs::read(p).with_context(|| format!("read {}", p.display()));

        // A stock vendor ramdisk: the recovery service init starts and the
        // default properties, plus a vendor fstab first-stage init needs.
        let mut stock_rd = Ramdisk { entries: Vec::new() };
        stock_rd.add(paths::RECOVERY, 0o755, b"stock recovery".to_vec()).unwrap();
        stock_rd.add(paths::PROP_DEFAULT, 0o644, b"ro.build.version.release=17\nro.secure=1\n".to_vec()).unwrap();
        stock_rd.add("first_stage_ramdisk/fstab.emmc", 0o644, b"/dev/block/by-name/userdata\n".to_vec()).unwrap();
        let vendor_ramdisk = stock_rd.encode().unwrap();

        let mut img = VendorBootImage {
            header: VendorHeader {
                page_size: 4096,
                kernel_addr: 0,
                ramdisk_addr: 0,
                vendor_ramdisk_size: 0,
                cmdline: Box::new([0u8; 2048]),
                tags_addr: 0,
                board_name: [0u8; 16],
                dtb_size: 0,
                dtb_addr: 0,
                v4: Some(VendorHeaderV4 {
                    vendor_ramdisk_table_size: 0,
                    vendor_ramdisk_table_entry_num: 0,
                    vendor_ramdisk_table_entry_size: 32,
                    bootconfig_size: 0,
                }),
            },
            vendor_ramdisk,
            dtb: vec![b'D'; 64],
            ramdisk_table: Vec::new(),
            bootconfig: Vec::new(),
        };
        img.set_vendor_ramdisk(img.vendor_ramdisk.clone());
        let total = 1 << 20;
        let stock = avb::footed(&img.to_bytes().unwrap(), "vendor_boot", total, &Sha256::digest(b"salt"), 7).unwrap();
        let stock_path = at("stock-vendor_boot.img");
        std::fs::write(&stock_path, &stock).unwrap();

        assert_eq!(partition_size(&stock_path).unwrap(), total);
        assert_eq!(avb::stock_rollback_index(&stock), Some(7));
        let mut parsed = VendorBootImage::parse(&stock).unwrap();
        assert_eq!(parsed.header.header_version(), 4);
        let mut rd = Ramdisk::decode(&parsed.fragments().unwrap()[0]).unwrap();
        refuse_custom(&rd, &stock_path).unwrap();
        skywardize(
            &mut rd,
            &read,
            &at("binary"),
            &at("system-init"),
            &at("config.toml"),
            &at("font.ttf"),
            &at("mono.ttf"),
            &at("mono-license.txt"),
            None,
        )
        .unwrap();
        parsed.set_fragment(0, rd.encode().unwrap()).unwrap();
        let rebuilt = parsed.to_bytes().unwrap();
        let whole = avb::footed(&rebuilt, "vendor_boot", total, &Sha256::digest(&rebuilt), 7).unwrap();
        let out = at("skyward-vendor_boot.img");
        std::fs::write(&out, &whole).unwrap();

        assert_eq!(avb::stock_rollback_index(&whole), Some(7), "the stock rollback index is carried over");
        let back = VendorBootImage::parse(&whole).unwrap();
        assert_eq!(back.dtb, vec![b'D'; 64], "the DTB is kept");
        let rd = ramdisk_of(&out).unwrap();
        assert_eq!(rd.find(paths::RECOVERY).unwrap().data, b"contents of binary");
        assert!(rd.find("first_stage_ramdisk/fstab.emmc").is_some(), "the vendor's first-stage files are kept");
        let props = String::from_utf8(rd.find(paths::PROP_DEFAULT).unwrap().data.clone()).unwrap();
        assert!(props.contains("ro.secure=0") && !props.contains("ro.build.version.release=17"));
    }
}
