//! Đọc file người vận hành có trần kích thước (lab.17 lane A).
//!
//! Mọi file client đọc từ đường dẫn người dùng/người vận hành —
//! cấu hình đã lưu (chứa token), file token, file CA, file khoá
//! PID và bản chụp cấu hình của doctor — đều qua đây. Trần áp
//! ngay trong lúc đọc theo chunk 8 KiB cố định, không bao giờ
//! yêu cầu quá `cap + 1` byte, nên file quá trần bị từ chối
//! fail-closed mà không nạp toàn bộ vào bộ nhớ, kể cả khi file
//! lớn lên giữa lúc đọc. Lỗi là loại cố định chỉ gồm loại file,
//! trần và loại lỗi I/O: không đường dẫn, không nội dung file,
//! an toàn để dán vào kênh hỗ trợ (doctor).

use std::path::Path;

/// Cấu hình đã lưu (JSON chứa token). Giữ đúng trần 64 KiB mà
/// `load_config` đã kiểm tra sau khi đọc từ trước; nay trần áp
/// trong lúc đọc. Cấu hình thật chỉ vài trăm byte.
pub(crate) const MAX_CONFIG_BYTES: u64 = 64 * 1024;

/// File token: token `tnl_…` thật dài 47 byte. 64 KiB là trần
/// lớp secret dùng chung phía broker.
pub const MAX_TOKEN_FILE_BYTES: u64 = 64 * 1024;

/// File CA PEM. Bundle gốc công cộng đầy đủ đo ~181 KiB trên
/// máy build (`ca-certificates.crt`, 2026-12-28); trần 1 MiB
/// gấp ~5 lần, đủ cho operator trỏ vào bundle hệ thống.
pub(crate) const MAX_CA_PEM_BYTES: u64 = 1024 * 1024;

/// File khoá PID: một số PID thập phân + newline. Quá trần coi
/// như khoá hỏng/cũ (fail-closed, không tin PID trong đó).
pub(crate) const MAX_LOCK_FILE_BYTES: u64 = 4 * 1024;

/// Bản chụp cấu hình doctor giữ để rollback: rộng hơn trần cấu
/// hình 16 lần để vẫn giữ được bản gốc bất thường, nhưng có
/// giới hạn; quá trần thì doctor từ chối sửa thay vì sửa mà
/// không có bản rollback trung thực.
pub(crate) const MAX_CONFIG_SNAPSHOT_BYTES: u64 = 1024 * 1024;

/// Vì sao đọc có trần thất bại. Không mang đường dẫn/nội dung.
#[derive(Debug)]
pub(crate) enum CappedReadError {
    Io(std::io::ErrorKind),
    TooLarge,
    InvalidUtf8,
}

/// Đọc tối đa `cap + 1` byte của `path`; lớn hơn là `TooLarge`
/// mà không đọc (hay cấp phát) phần còn lại.
pub(crate) fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, CappedReadError> {
    let file = std::fs::File::open(path).map_err(|e| CappedReadError::Io(e.kind()))?;
    read_capped_reader(file, cap)
}

/// Đọc có giới hạn theo chunk từ mọi reader (file; cũng là
/// dạng đọc secret từ stdin phải theo). Không yêu cầu quá
/// `cap + 1` byte tổng cộng, chunk 8 KiB cố định.
pub(crate) fn read_capped_reader<R: std::io::Read>(
    mut reader: R,
    cap: u64,
) -> Result<Vec<u8>, CappedReadError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        // Một byte quá trần là đủ chứng minh quá kích thước.
        let want = ((cap + 1) - buf.len() as u64).min(chunk.len() as u64) as usize;
        if want == 0 {
            return Err(CappedReadError::TooLarge);
        }
        let n = reader
            .read(&mut chunk[..want])
            .map_err(|e| CappedReadError::Io(e.kind()))?;
        if n == 0 {
            return Ok(buf);
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() as u64 > cap {
            return Err(CappedReadError::TooLarge);
        }
    }
}

/// Đọc có trần và bắt buộc UTF-8 hợp lệ (các điểm
/// `read_to_string` cũ). UTF-8 hỏng là loại cố định riêng,
/// không vọng lại nội dung.
pub(crate) fn read_capped_string(path: &Path, cap: u64) -> Result<String, CappedReadError> {
    let bytes = read_capped(path, cap)?;
    String::from_utf8(bytes).map_err(|_| CappedReadError::InvalidUtf8)
}

/// Thông điệp loại cố định cho lỗi đọc có trần của một loại
/// file (vd `cấu hình`, `token`, `CA`). Không bao giờ chứa
/// đường dẫn hay nội dung file.
pub(crate) fn capped_error_message(kind: &str, cap: u64, err: &CappedReadError) -> String {
    match err {
        CappedReadError::Io(kind_err) => format!("không đọc được file {kind} ({kind_err:?})"),
        CappedReadError::TooLarge => {
            format!("file {kind} vượt giới hạn kích thước ({cap} byte) — từ chối")
        }
        CappedReadError::InvalidUtf8 => format!("file {kind} không phải UTF-8 hợp lệ"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lab.17 lane A: đúng trần đọc được, trần+1 và vượt xa bị
    /// từ chối, file thiếu chỉ báo loại lỗi, UTF-8 hỏng là loại
    /// riêng, thông điệp không chứa đường dẫn/nội dung.
    #[test]
    fn capped_read_boundary_missing_and_clean_errors() {
        let marker = "CAPPED-SECRET-MARKER";
        let dir = std::env::temp_dir().join(format!(
            "tunnello-client-capped-{marker}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("operator-file");
        let cap = 4096u64;

        std::fs::write(&path, vec![b'a'; cap as usize]).unwrap();
        assert_eq!(read_capped(&path, cap).unwrap().len() as u64, cap);

        for size in [cap as usize + 1, cap as usize * 64] {
            std::fs::write(&path, marker.repeat(size / marker.len() + 1)).unwrap();
            let err = read_capped(&path, cap).unwrap_err();
            assert!(matches!(err, CappedReadError::TooLarge));
            let msg = capped_error_message("token", cap, &err);
            assert_eq!(
                msg,
                "file token vượt giới hạn kích thước (4096 byte) — từ chối"
            );
            assert!(!msg.contains(marker), "content leaked: {msg}");
            assert!(!msg.contains("operator-file"), "path leaked: {msg}");
        }

        let err = read_capped(&dir.join("absent"), cap).unwrap_err();
        assert!(matches!(
            err,
            CappedReadError::Io(std::io::ErrorKind::NotFound)
        ));
        assert_eq!(
            capped_error_message("token", cap, &err),
            "không đọc được file token (NotFound)"
        );

        std::fs::write(&path, [0xff, 0xfe, 0xfd]).unwrap();
        let err = read_capped_string(&path, cap).unwrap_err();
        assert!(matches!(err, CappedReadError::InvalidUtf8));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Dạng reader dừng ở trần+1 kể cả khi nguồn vô hạn.
    #[test]
    fn capped_reader_is_bounded() {
        let err = read_capped_reader(std::io::repeat(b'x'), 1024).unwrap_err();
        assert!(matches!(err, CappedReadError::TooLarge));
        assert_eq!(read_capped_reader(&b"short"[..], 1024).unwrap(), b"short");
    }
}
