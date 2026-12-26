#[path = "../src/display/surface_reattach.rs"]
mod surface_reattach;

use surface_reattach::{EglWindowOps, reattach_window_surface};

const TRANSFORM_ROT_0: u32 = 0;
const TRANSFORM_ROT_90: u32 = 4;
const TRANSFORM_ROT_270: u32 = 7;

const REATTACH_LOG: [&str; 5] = [
    "release_current",
    "destroy_surface",
    "create_surface",
    "make_current",
    "set_swap_interval",
];

/// Models Android's `SurfaceView` `BLASTBufferQueue` + EGL single-producer and pre-rotation
/// behavior:
/// - `ANativeWindow` permits only one connected `NATIVE_WINDOW_API_EGL` producer at a time;
///   calling `eglCreateWindowSurface` before destroying the existing surface on the same window
///   fails (`EGL_BAD_ALLOC` / `BufferQueueProducer::connect: already connected`).
/// - An existing `EGLSurface` keeps its dequeued buffer geometry `(width, height)` and transform
///   hint until destroyed and recreated; submitting a stale-transform buffer to `BLASTBufferQueue`
///   causes `rejecting buffer` (or half-screen crop + aspect-ratio squish).
struct FakeAndroidEgl {
    next_surface_id: usize,
    /// `BLASTBufferQueue` requested size and transform hint for newly created surfaces.
    bbq_size: (i32, i32),
    bbq_transform: u32,
    /// Currently connected `ANativeWindow` ID (single EGL producer invariant).
    connected_window: Option<usize>,
    /// Live surfaces: `(surface_id, window_id, cached_size, cached_transform)`.
    surfaces: Vec<(usize, usize, (i32, i32), u32)>,
    current_surface: Option<usize>,
    swap_interval: Option<i32>,
    fail_create: bool,
    fail_make_current: bool,
    log: Vec<&'static str>,
}

impl FakeAndroidEgl {
    fn new(initial_size: (i32, i32), initial_transform: u32) -> (Self, usize) {
        let mut egl = Self {
            next_surface_id: 1,
            bbq_size: initial_size,
            bbq_transform: initial_transform,
            connected_window: None,
            surfaces: Vec::new(),
            current_surface: None,
            swap_interval: None,
            fail_create: false,
            fail_make_current: false,
            log: Vec::new(),
        };
        let surf = egl.create_surface(1).expect("initial create_surface");
        assert!(egl.make_current(surf));
        egl.set_swap_interval(0);
        egl.log.clear();
        (egl, surf)
    }

    fn query_surface(&self, surface_id: usize) -> ((i32, i32), u32) {
        self.surfaces
            .iter()
            .find(|(id, ..)| *id == surface_id)
            .map(|(_, _, sz, tr)| (*sz, *tr))
            .expect("live surface")
    }
}

impl EglWindowOps for FakeAndroidEgl {
    type Surface = usize;
    type Window = usize;

    fn release_current(&mut self) {
        self.log.push("release_current");
        self.current_surface = None;
    }

    fn destroy_surface(&mut self, surface: usize) {
        self.log.push("destroy_surface");
        if self.current_surface == Some(surface) {
            self.current_surface = None;
        }
        if let Some(pos) = self.surfaces.iter().position(|(id, ..)| *id == surface) {
            let (_, win, ..) = self.surfaces.remove(pos);
            if self.connected_window == Some(win) {
                self.connected_window = None;
            }
        }
    }

    fn create_surface(&mut self, window: usize) -> Option<usize> {
        self.log.push("create_surface");
        if self.fail_create {
            return None;
        }
        // Android BufferQueueProducer::connect refuses a second EGL producer on the same window.
        if self.connected_window == Some(window) {
            self.log.push("create_surface_rejected_already_connected");
            return None;
        }
        let id = self.next_surface_id;
        self.next_surface_id += 1;
        self.connected_window = Some(window);
        self.surfaces
            .push((id, window, self.bbq_size, self.bbq_transform));
        Some(id)
    }

    fn make_current(&mut self, surface: usize) -> bool {
        self.log.push("make_current");
        if self.fail_make_current {
            return false;
        }
        self.current_surface = Some(surface);
        true
    }

    fn set_swap_interval(&mut self, interval: i32) {
        self.log.push("set_swap_interval");
        self.swap_interval = Some(interval);
    }
}

#[test]
fn same_window_rotation_recreates_egl_surface_with_new_size_and_transform() {
    // Initial Portrait attach on ANativeWindow #1 (1264x2650, ROT_0).
    let (mut egl, initial_surf) = FakeAndroidEgl::new((1264, 2650), TRANSFORM_ROT_0);
    let mut current_surface = Some(initial_surf);

    // 1. Rotate Portrait -> Landscape (90 deg): SurfaceView keeps ANativeWindow #1, updates
    //    BLASTBufferQueue to 2650x1264 and transform hint to ROT_270 (7).
    egl.bbq_size = (2650, 1264);
    egl.bbq_transform = TRANSFORM_ROT_270;
    assert!(reattach_window_surface(&mut egl, &mut current_surface, 1));
    let land_surf = current_surface.expect("landscape surface");
    assert_ne!(
        land_surf, initial_surf,
        "same-window rotation must recreate EGLSurface instead of keeping stale pre-dequeued buffer"
    );
    assert_eq!(
        egl.query_surface(land_surf),
        ((2650, 1264), TRANSFORM_ROT_270),
        "landscape EGLSurface must immediately report 2650x1264 and ROT_270"
    );
    assert_eq!(egl.log, REATTACH_LOG);

    // 2. Rotate Landscape (90 deg) -> Reverse Landscape (270 deg): dimensions stay 2650x1264,
    //    but transform hint flips from ROT_270 (7) to ROT_90 (4).
    egl.log.clear();
    egl.bbq_transform = TRANSFORM_ROT_90;
    assert!(reattach_window_surface(&mut egl, &mut current_surface, 1));
    let rev_land_surf = current_surface.expect("reverse landscape surface");
    assert_ne!(rev_land_surf, land_surf);
    assert_eq!(
        egl.query_surface(rev_land_surf),
        ((2650, 1264), TRANSFORM_ROT_90)
    );
    assert_eq!(egl.log, REATTACH_LOG);

    // 3. Rotate back to Portrait (0 deg): BLASTBufferQueue returns to 1264x2650, ROT_0 (0).
    egl.log.clear();
    egl.bbq_size = (1264, 2650);
    egl.bbq_transform = TRANSFORM_ROT_0;
    assert!(reattach_window_surface(&mut egl, &mut current_surface, 1));
    let port_surf = current_surface.expect("portrait surface");
    assert_ne!(port_surf, rev_land_surf);
    assert_eq!(
        egl.query_surface(port_surf),
        ((1264, 2650), TRANSFORM_ROT_0)
    );
    assert_eq!(egl.log, REATTACH_LOG);
    assert_eq!(egl.surfaces.len(), 1);
    assert_eq!(egl.current_surface, Some(port_surf));
    assert_eq!(egl.swap_interval, Some(0));
}

#[test]
fn different_window_reattach_destroys_old_surface_and_binds_new_window() {
    let (mut egl, initial_surf) = FakeAndroidEgl::new((1264, 2650), TRANSFORM_ROT_0);
    let mut current_surface = Some(initial_surf);

    egl.bbq_size = (2650, 1264);
    egl.bbq_transform = TRANSFORM_ROT_270;
    assert!(reattach_window_surface(&mut egl, &mut current_surface, 2));
    let new_surf = current_surface.expect("new surface");
    assert_ne!(new_surf, initial_surf);
    assert_eq!(egl.connected_window, Some(2));
    assert_eq!(egl.current_surface, Some(new_surf));
    assert_eq!(egl.surfaces.len(), 1);
    assert_eq!(
        egl.query_surface(new_surf),
        ((2650, 1264), TRANSFORM_ROT_270)
    );
    assert_eq!(egl.log, REATTACH_LOG);
}

#[test]
fn failed_create_or_make_current_leaves_no_leaked_surface() {
    let (mut egl, initial_surf) = FakeAndroidEgl::new((1264, 2650), TRANSFORM_ROT_0);
    let mut current_surface = Some(initial_surf);
    egl.fail_create = true;
    assert!(!reattach_window_surface(&mut egl, &mut current_surface, 1));
    assert_eq!(current_surface, None);
    assert_eq!(egl.current_surface, None);
    assert!(egl.surfaces.is_empty());
    assert_eq!(egl.connected_window, None);
    assert_eq!(
        egl.log,
        vec!["release_current", "destroy_surface", "create_surface"]
    );

    // Subsequent attach from `None` skips release/destroy and binds cleanly.
    egl.fail_create = false;
    egl.log.clear();
    assert!(reattach_window_surface(&mut egl, &mut current_surface, 1));
    assert!(current_surface.is_some());
    assert_eq!(egl.current_surface, current_surface);
    assert_eq!(
        egl.log,
        vec!["create_surface", "make_current", "set_swap_interval"]
    );

    let (mut egl2, initial_surf2) = FakeAndroidEgl::new((1264, 2650), TRANSFORM_ROT_0);
    let mut current_surface2 = Some(initial_surf2);
    egl2.fail_make_current = true;
    assert!(!reattach_window_surface(
        &mut egl2,
        &mut current_surface2,
        1
    ));
    assert_eq!(current_surface2, None);
    assert_eq!(egl2.current_surface, None);
    assert!(egl2.surfaces.is_empty());
    assert_eq!(egl2.connected_window, None);
    assert_eq!(
        egl2.log,
        vec![
            "release_current",
            "destroy_surface",
            "create_surface",
            "make_current",
            "destroy_surface",
        ]
    );
}
