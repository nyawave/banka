use std::task::{Context, Poll};

pub trait Link {
    /// Passes the next frame from the guest to `f`, or registers the waker and returns `Pending`.
    ///
    /// Checksums in the frame may be missing or partial, they are never verified. Frames may be
    /// larger than the MTU (TCP segmentation offload), up to 64 KiB of IP packet.
    fn poll_recv(&mut self, cx: &mut Context<'_>, f: &mut dyn FnMut(&[u8])) -> Poll<()>;

    /// Sends a frame to the guest. Returns `false`, without side effects, when there is no
    /// receive buffer available; the gateway then waits for [`poll_send_ready`](Self::poll_send_ready).
    ///
    /// IPv4 and ICMP checksums are valid. TCP checksums are always zero and UDP checksums are
    /// omitted, so the device has to tell the guest that the data is valid
    /// (`VIRTIO_NET_HDR_F_DATA_VALID`).
    fn try_send(&mut self, frame: &[u8]) -> bool;

    fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<()>;

    fn flush(&mut self);
}
