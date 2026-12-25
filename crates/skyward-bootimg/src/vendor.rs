//! Android `vendor_boot` images with header version 3 or 4 (signature
//! `VNDRBOOT`), split into their header, vendor ramdisk, DTB and bootconfig.
//!
//! Unlike a `boot` / `recovery` image, a `vendor_boot` image carries no
//! kernel: the kernel is in `boot`, and the generic first-stage ramdisk is in
//! `init_boot`. The vendor ramdisk holds the vendor's first-stage files
//! (fstab, kernel modules, ueventd rules) and, in header version 4, is split
//! into several independently LZ4-compressed fragments described by a table.
//! Each fragment is a legacy LZ4 stream, so concatenating them in table order
//! gives one stream that `Ramdisk::decode` reads whole.

use abootimg_oxide::binrw::{io::Cursor, BinRead, BinWrite};
use abootimg_oxide::{EitherHeader, VendorHeader};
use anyhow::{anyhow, bail, ensure, Context, Result};
use std::fs;
use std::path::Path;

/// A `vendor_boot` image read into memory so its ramdisk can be inspected or
/// changed and the image written again.
pub struct VendorBootImage {
    pub header: VendorHeader,
    /// The whole vendor ramdisk section: one legacy LZ4 stream in version 3,
    /// or the fragments concatenated in table order in version 4.
    pub vendor_ramdisk: Vec<u8>,
    pub dtb: Vec<u8>,
    /// The version 4 vendor ramdisk table, kept verbatim so unchanged images
    /// round-trip byte for byte.
    pub ramdisk_table: Vec<u8>,
    pub bootconfig: Vec<u8>,
}

fn section(bytes: &[u8], at: usize, len: usize, what: &str) -> Result<Vec<u8>> {
    bytes.get(at..at + len).map(<[u8]>::to_vec).ok_or_else(|| anyhow!("{what} runs past the end of the image"))
}

impl VendorBootImage {
    pub fn read(path: &Path) -> Result<Self> {
        let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
        VendorBootImage::parse(&bytes).with_context(|| format!("read {}", path.display()))
    }

    /// The image `bytes` hold, as a partition holds it: the vendor boot image
    /// followed by whatever fills the partition after it.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let header = match EitherHeader::read(&mut Cursor::new(bytes)).context("header")? {
            EitherHeader::Vendor(h) => h,
            EitherHeader::Standard(_) => bail!("this is a boot image, not a vendor_boot image"),
        };
        let page = header.page_size as usize;
        ensure_page_size(page)?;
        let vendor_ramdisk = section(bytes, header.ramdisk_position(), header.vendor_ramdisk_size as usize, "vendor ramdisk")?;
        let dtb = section(bytes, header.dtb_position(), header.dtb_size as usize, "DTB")?;
        let (ramdisk_table, bootconfig) = match &header.v4 {
            Some(v4) => {
                let table = section(bytes, header.ramdisk_table_position(), v4.vendor_ramdisk_table_size as usize, "vendor ramdisk table")?;
                let config = match header.bootconfig_position() {
                    Some(at) => section(bytes, at, v4.bootconfig_size as usize, "bootconfig")?,
                    None => Vec::new(),
                };
                (table, config)
            }
            None => (Vec::new(), Vec::new()),
        };
        Ok(VendorBootImage { header, vendor_ramdisk, dtb, ramdisk_table, bootconfig })
    }

    /// The vendor ramdisk's fragments in the order the kernel unpacks them.
    /// In version 3 there is one fragment, the whole section; in version 4 the
    /// table gives each fragment's offset and size within the section.
    pub fn fragments(&self) -> Result<Vec<Vec<u8>>> {
        let Some(v4) = &self.header.v4 else {
            return Ok(vec![self.vendor_ramdisk.clone()]);
        };
        let entry_size = v4.vendor_ramdisk_table_entry_size as usize;
        ensure!(entry_size >= 8, "a vendor ramdisk table entry is {entry_size} bytes, too short for size and offset");
        ensure!(
            self.ramdisk_table.len() == v4.vendor_ramdisk_table_entry_num as usize * entry_size,
            "the vendor ramdisk table holds {} bytes where {} entries of {entry_size} bytes were named",
            self.ramdisk_table.len(),
            v4.vendor_ramdisk_table_entry_num
        );
        let mut out = Vec::with_capacity(v4.vendor_ramdisk_table_entry_num as usize);
        for entry in self.ramdisk_table.chunks_exact(entry_size) {
            let size = u32::from_le_bytes(entry[0..4].try_into().unwrap()) as usize;
            let offset = u32::from_le_bytes(entry[4..8].try_into().unwrap()) as usize;
            out.push(section(&self.vendor_ramdisk, offset, size, "vendor ramdisk fragment")?);
        }
        Ok(out)
    }

    /// Replace the vendor ramdisk with `data` (one legacy LZ4 stream). For a
    /// version 4 image the table is rebuilt to describe that single fragment,
    /// keeping the entry size the firmware uses.
    pub fn set_vendor_ramdisk(&mut self, data: Vec<u8>) {
        self.vendor_ramdisk = data;
        if let Some(v4) = &mut self.header.v4 {
            let entry_size = (v4.vendor_ramdisk_table_entry_size as usize).max(32);
            let mut table = vec![0u8; entry_size];
            table[0..4].copy_from_slice(&(self.vendor_ramdisk.len() as u32).to_le_bytes());
            // offset 0, type 0 (vendor ramdisk), empty name.
            v4.vendor_ramdisk_table_entry_size = u32::try_from(entry_size).expect("table entry size");
            v4.vendor_ramdisk_table_entry_num = 1;
            v4.vendor_ramdisk_table_size = u32::try_from(entry_size).expect("table size");
            self.ramdisk_table = table;
        }
    }

    /// The type each fragment's table entry names, in table order: 2 marks
    /// the fragment that carries the stock recovery's own ramdisk, 1 the
    /// platform's first-stage one. A version 3 image names no types, and
    /// none are given.
    pub fn fragment_types(&self) -> Result<Vec<u32>> {
        let Some(v4) = &self.header.v4 else { return Ok(Vec::new()) };
        let entry_size = v4.vendor_ramdisk_table_entry_size as usize;
        ensure!(entry_size >= 12, "a vendor ramdisk table entry is {entry_size} bytes, too short for a type");
        let mut types = Vec::with_capacity(v4.vendor_ramdisk_table_entry_num as usize);
        for entry in self.ramdisk_table.chunks_exact(entry_size) {
            types.push(u32::from_le_bytes(entry[8..12].try_into().unwrap()));
        }
        Ok(types)
    }

    /// Replace only fragment `index`'s compressed ramdisk with `data`, leaving
    /// the other fragments and every table entry's type, name and other fields
    /// untouched. On a device whose recovery lives in vendor_boot, one
    /// fragment carries the stock recovery ramdisk (`system/bin/recovery`,
    /// adbd, init and the libraries) while others carry vendor modules or
    /// recovery resources; only the former is rebuilt.
    pub fn set_fragment(&mut self, index: usize, data: Vec<u8>) -> Result<()> {
        let mut fragments = self.fragments()?;
        ensure!(index < fragments.len(), "vendor_boot has {} fragments, no fragment {index}", fragments.len());
        fragments[index] = data;
        self.vendor_ramdisk = fragments.concat();
        if let Some(v4) = &mut self.header.v4 {
            let entry_size = v4.vendor_ramdisk_table_entry_size as usize;
            ensure!(entry_size >= 8, "a vendor ramdisk table entry is {entry_size} bytes, too short for size and offset");
            ensure!(
                self.ramdisk_table.len() == fragments.len() * entry_size,
                "the vendor ramdisk table holds {} entries where {} fragments are present",
                self.ramdisk_table.len() / entry_size,
                fragments.len()
            );
            let mut offset = 0u32;
            for (fragment, entry) in fragments.iter().zip(self.ramdisk_table.chunks_exact_mut(entry_size)) {
                let size = u32::try_from(fragment.len()).context("vendor ramdisk fragment size")?;
                entry[0..4].copy_from_slice(&size.to_le_bytes());
                entry[4..8].copy_from_slice(&offset.to_le_bytes());
                offset = offset.checked_add(size).context("vendor ramdisk total size")?;
            }
        }
        Ok(())
    }

    /// The image with sizes taken from its parts, laid out over page-sized
    /// sections as the `VNDRBOOT` header's position methods expect.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let page = self.header.page_size as usize;
        ensure_page_size(page)?;
        let mut header = self.header.clone();
        header.vendor_ramdisk_size = u32::try_from(self.vendor_ramdisk.len()).context("vendor ramdisk size")?;
        header.dtb_size = u32::try_from(self.dtb.len()).context("DTB size")?;
        if let Some(v4) = &mut header.v4 {
            v4.vendor_ramdisk_table_size = u32::try_from(self.ramdisk_table.len()).context("vendor ramdisk table size")?;
            v4.vendor_ramdisk_table_entry_num = u32::try_from(self.ramdisk_table.len() / v4.vendor_ramdisk_table_entry_size as usize)
                .context("vendor ramdisk table entry number")?;
            v4.bootconfig_size = u32::try_from(self.bootconfig.len()).context("bootconfig size")?;
        }
        let mut out = Cursor::new(Vec::new());
        header.write(&mut out).context("write header")?;
        let mut out = out.into_inner();
        pad(&mut out, page);
        out.extend_from_slice(&self.vendor_ramdisk);
        pad(&mut out, page);
        out.extend_from_slice(&self.dtb);
        pad(&mut out, page);
        out.extend_from_slice(&self.ramdisk_table);
        pad(&mut out, page);
        out.extend_from_slice(&self.bootconfig);
        pad(&mut out, page);
        Ok(out)
    }
}

fn ensure_page_size(page: usize) -> Result<()> {
    anyhow::ensure!(page.is_power_of_two() && page >= 512, "vendor_boot page size is {page}, not a power of two of at least 512");
    Ok(())
}

fn pad(out: &mut Vec<u8>, page: usize) {
    out.resize(out.len().div_ceil(page) * page, 0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use abootimg_oxide::{VendorHeader, VendorHeaderV4};

    fn header(v4: bool) -> VendorHeader {
        VendorHeader {
            page_size: 4096,
            kernel_addr: 0,
            ramdisk_addr: 0,
            vendor_ramdisk_size: 0,
            cmdline: Box::new([0u8; 2048]),
            tags_addr: 0,
            board_name: [0u8; 16],
            dtb_size: 0,
            dtb_addr: 0,
            v4: v4.then_some(VendorHeaderV4 {
                vendor_ramdisk_table_size: 0,
                vendor_ramdisk_table_entry_num: 0,
                vendor_ramdisk_table_entry_size: 32,
                bootconfig_size: 0,
            }),
        }
    }

    #[test]
    fn a_version_3_image_round_trips_its_sections() {
        let mut img = VendorBootImage {
            header: header(false),
            vendor_ramdisk: vec![b'R'; 5000],
            dtb: vec![b'D'; 777],
            ramdisk_table: Vec::new(),
            bootconfig: Vec::new(),
        };
        let bytes = img.to_bytes().unwrap();
        let back = VendorBootImage::parse(&bytes).unwrap();
        assert_eq!(back.header.header_version(), 3);
        assert_eq!(back.vendor_ramdisk, img.vendor_ramdisk);
        assert_eq!(back.dtb, img.dtb);
        assert_eq!(back.fragments().unwrap(), vec![img.vendor_ramdisk.clone()]);
        img.set_vendor_ramdisk(vec![b'X'; 6000]);
        let back = VendorBootImage::parse(&img.to_bytes().unwrap()).unwrap();
        assert_eq!(back.vendor_ramdisk, vec![b'X'; 6000]);
        assert_eq!(back.dtb, vec![b'D'; 777]);
    }

    #[test]
    fn a_version_4_image_reads_its_fragments_and_rebuilds_the_table() {
        let mut img = VendorBootImage {
            header: header(true),
            vendor_ramdisk: [vec![b'A'; 100], vec![b'B'; 200]].concat(),
            dtb: vec![b'D'; 10],
            ramdisk_table: Vec::new(),
            bootconfig: b"androidboot.foo=bar\0".to_vec(),
        };
        let mut table = vec![0u8; 64];
        table[0..4].copy_from_slice(&100u32.to_le_bytes());
        table[4..8].copy_from_slice(&0u32.to_le_bytes());
        table[32..36].copy_from_slice(&200u32.to_le_bytes());
        table[36..40].copy_from_slice(&100u32.to_le_bytes());
        img.ramdisk_table = table;
        img.header.v4.as_mut().unwrap().vendor_ramdisk_table_entry_num = 2;
        let bytes = img.to_bytes().unwrap();
        let back = VendorBootImage::parse(&bytes).unwrap();
        assert_eq!(back.header.header_version(), 4);
        assert_eq!(back.fragments().unwrap(), vec![vec![b'A'; 100], vec![b'B'; 200]]);
        assert_eq!(back.bootconfig, b"androidboot.foo=bar\0");
        img.set_vendor_ramdisk(vec![b'Z'; 300]);
        let back = VendorBootImage::parse(&img.to_bytes().unwrap()).unwrap();
        assert_eq!(back.fragments().unwrap(), vec![vec![b'Z'; 300]]);
        assert_eq!(back.bootconfig, b"androidboot.foo=bar\0");
    }

    #[test]
    fn replacing_one_fragment_keeps_the_others_and_their_table_fields() {
        let mut img = VendorBootImage {
            header: header(true),
            vendor_ramdisk: [vec![b'A'; 100], vec![b'B'; 200]].concat(),
            dtb: Vec::new(),
            ramdisk_table: Vec::new(),
            bootconfig: Vec::new(),
        };
        // Two 32-byte entries, the second with type 2 and a name, as a
        // recovery-in-vendor_boot device has.
        let mut table = vec![0u8; 64];
        table[0..4].copy_from_slice(&100u32.to_le_bytes());
        table[8] = 1;
        table[32..36].copy_from_slice(&200u32.to_le_bytes());
        table[36..40].copy_from_slice(&100u32.to_le_bytes());
        table[40] = 2;
        table[44..52].copy_from_slice(b"recovery");
        img.ramdisk_table = table;
        img.header.v4.as_mut().unwrap().vendor_ramdisk_table_entry_num = 2;

        img.set_fragment(0, vec![b'Z'; 150]).unwrap();
        let back = VendorBootImage::parse(&img.to_bytes().unwrap()).unwrap();
        assert_eq!(back.fragments().unwrap(), vec![vec![b'Z'; 150], vec![b'B'; 200]]);
        assert_eq!(back.ramdisk_table[0..8], [150, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(back.ramdisk_table[32..40], [200, 0, 0, 0, 150, 0, 0, 0]);
        assert_eq!(back.ramdisk_table[8], 1, "the first fragment's type is kept");
        assert_eq!(back.ramdisk_table[40], 2, "the second fragment's type is kept");
        assert_eq!(back.ramdisk_table[44..52], *b"recovery", "the second fragment's name is kept");
    }

    #[test]
    fn a_boot_image_is_refused() {
        let mut bytes = Cursor::new(Vec::new());
        abootimg_oxide::Header::V3(abootimg_oxide::HeaderV3 {
            kernel_size: 0,
            ramdisk_size: 0,
            osversionpatch: abootimg_oxide::OsVersionPatch(0),
            cmdline: Box::new([0; 1536]),
            v4_signature_size: Some(0),
        })
        .write(&mut bytes)
        .unwrap();
        assert!(VendorBootImage::parse(&bytes.into_inner()).is_err(), "a boot image is not a vendor_boot image");
    }
}
