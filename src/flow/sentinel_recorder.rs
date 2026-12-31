//! 会话级真实交互事件录制器（非 VM 横向基础组件）。
//!
//! 用于在真实业务状态迁移节点（页面打开、焦点切换、表单输入、按钮点击、页面滚动）
//! 按真实毫秒时间戳记录交互轨迹，并在 `so`（Session Observer）阶段优先回放录制轨迹，
//! 替代固定脚本模板（例如硬编码按键与无间隔线性坐标）。
//!
//! 安全边界：
//! * 最多保留最近 [`MAX_RECORDED_EVENTS`]（256）条事件，环形淘汰旧事件，防止长会话 OOM；
//! * 敏感输入（密码、OTP、卡密等）必须使用 [`SessionInteractionRecorder::record_masked_typing`]，
//!   严禁把明文凭据写入内存事件队列。

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub use crate::so::{RecordedInteractionEvent, RecordedInteractionKind};

/// 单会话保留的最大交互事件数（对齐行业标准 256 条环形缓冲上限）。
pub const MAX_RECORDED_EVENTS: usize = 256;

#[derive(Debug)]
struct RecorderInner {
    device_id: String,
    events: VecDeque<RecordedInteractionEvent>,
    cursor_x: f64,
    cursor_y: f64,
    scroll_y: f64,
    last_epoch_ms: u64,
}

/// 线程安全、可跨异步任务克隆共享的会话交互录制器。
#[derive(Debug, Clone)]
pub struct SessionInteractionRecorder {
    inner: Arc<Mutex<RecorderInner>>,
}

impl Default for SessionInteractionRecorder {
    fn default() -> Self {
        Self::new("")
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn key_to_dom_code(key: &str) -> String {
    match key {
        "Tab" => "Tab".to_string(),
        "Enter" => "Enter".to_string(),
        "Backspace" => "Backspace".to_string(),
        " " => "Space".to_string(),
        "@" => "Digit2".to_string(),
        "." => "Period".to_string(),
        "-" => "Minus".to_string(),
        "_" => "Minus".to_string(),
        s if s.len() == 1 => {
            let ch = s.chars().next().unwrap_or('a');
            if ch.is_ascii_alphabetic() {
                format!("Key{}", ch.to_ascii_uppercase())
            } else if ch.is_ascii_digit() {
                format!("Digit{ch}")
            } else {
                "Unidentified".to_string()
            }
        }
        other => other.to_string(),
    }
}

impl SessionInteractionRecorder {
    pub fn new(device_id: impl Into<String>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(RecorderInner {
                device_id: device_id.into(),
                events: VecDeque::with_capacity(64),
                cursor_x: 320.0,
                cursor_y: 220.0,
                scroll_y: 0.0,
                last_epoch_ms: now_epoch_ms(),
            })),
        }
    }

    pub fn device_id(&self) -> String {
        self.inner
            .lock()
            .map(|g| g.device_id.clone())
            .unwrap_or_default()
    }

    fn push_locked(inner: &mut RecorderInner, kind: RecordedInteractionKind, epoch_ms: u64) {
        let ts = if epoch_ms >= inner.last_epoch_ms {
            epoch_ms
        } else {
            inner.last_epoch_ms.saturating_add(1)
        };
        inner.last_epoch_ms = ts;
        if inner.events.len() >= MAX_RECORDED_EVENTS {
            inner.events.pop_front();
        }
        inner.events.push_back(RecordedInteractionEvent { kind, epoch_ms: ts });
    }

    /// 录制鼠标移动（自动计算与上次位置的 `dx`/`dy`）。
    pub fn record_pointer_move(&self, x: f64, y: f64) {
        if let Ok(mut g) = self.inner.lock() {
            let dx = x - g.cursor_x;
            let dy = y - g.cursor_y;
            g.cursor_x = x;
            g.cursor_y = y;
            let ts = now_epoch_ms();
            Self::push_locked(&mut g, RecordedInteractionKind::PointerMove { x, y, dx, dy }, ts);
        }
    }

    /// 从当前位置平滑录制一段二次贝塞尔曲线指针接近并点击目标坐标（用于按钮/输入框聚焦节点）。
    pub fn record_focus_and_click(&self, target_x: f64, target_y: f64) {
        if let Ok(mut g) = self.inner.lock() {
            let start_x = g.cursor_x;
            let start_y = g.cursor_y;
            let dx_total = target_x - start_x;
            let dy_total = target_y - start_y;
            let dist = (dx_total * dx_total + dy_total * dy_total).sqrt();
            let base_ts = now_epoch_ms().max(g.last_epoch_ms);
            let mut seed = base_ts
                ^ start_x.to_bits().rotate_left(17)
                ^ target_x.to_bits().rotate_left(31)
                ^ target_y.to_bits().rotate_left(47);
            if seed == 0 {
                seed = 0x9e37_79b9_7f4a_7c15;
            }
            let mut next_u64 = || {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed
            };

            let raw_steps = if dist < 60.0 {
                5usize
            } else if dist < 180.0 {
                5usize + ((next_u64() & 1) as usize)
            } else if dist < 360.0 {
                6usize + ((next_u64() & 1) as usize)
            } else {
                7usize + ((next_u64() & 1) as usize)
            };
            let steps = raw_steps.clamp(5, 8);

            let (norm_x, norm_y) = if dist > 1e-3 {
                (-dy_total / dist, dx_total / dist)
            } else {
                (0.0, 1.0)
            };
            let sign = if (next_u64() & 1) == 0 { 1.0 } else { -1.0 };
            let arc = 6.0 + ((next_u64() % 1201) as f64 / 100.0);
            let ctrl_x = (start_x + target_x) * 0.5 + norm_x * sign * arc;
            let ctrl_y = (start_y + target_y) * 0.5 + norm_y * sign * arc;

            let mut cur_ts = base_ts;
            for i in 1..=steps {
                let linear = i as f64 / steps as f64;
                let u = 1.0 - (1.0 - linear) * (1.0 - linear);
                let (nx, ny) = if i == steps {
                    (target_x, target_y)
                } else {
                    let inv = 1.0 - u;
                    (
                        (inv * inv * start_x + 2.0 * inv * u * ctrl_x + u * u * target_x).round(),
                        (inv * inv * start_y + 2.0 * inv * u * ctrl_y + u * u * target_y).round(),
                    )
                };
                let dx = nx - g.cursor_x;
                let dy = ny - g.cursor_y;
                g.cursor_x = nx;
                g.cursor_y = ny;
                // 前快后慢（ease-out 末尾减速）叠加 18..=52ms 抖动
                let jitter = 18u64 + (next_u64() % 35);
                let ease_extra = ((linear * linear) * 18.0).round() as u64;
                cur_ts = cur_ts.saturating_add(jitter + ease_extra);
                Self::push_locked(
                    &mut g,
                    RecordedInteractionKind::PointerMove {
                        x: nx,
                        y: ny,
                        dx,
                        dy,
                    },
                    cur_ts,
                );
            }
            let click_delay = 32u64 + (next_u64() % 47);
            Self::push_locked(
                &mut g,
                RecordedInteractionKind::Click {
                    x: target_x,
                    y: target_y,
                    button: 0,
                },
                cur_ts.saturating_add(click_delay),
            );
        }
    }

    /// 录制单击事件。
    pub fn record_click(&self, x: f64, y: f64) {
        if let Ok(mut g) = self.inner.lock() {
            g.cursor_x = x;
            g.cursor_y = y;
            let ts = now_epoch_ms();
            Self::push_locked(
                &mut g,
                RecordedInteractionKind::Click { x, y, button: 0 },
                ts,
            );
        }
    }

    /// 录制页面滚动事件（附带滚轮事件）。
    pub fn record_scroll(&self, delta_y: f64) {
        if let Ok(mut g) = self.inner.lock() {
            let x = g.cursor_x;
            let y = g.cursor_y;
            let next_y = (g.scroll_y + delta_y).max(0.0);
            g.scroll_y = next_y;
            let ts = now_epoch_ms();
            Self::push_locked(
                &mut g,
                RecordedInteractionKind::Wheel { delta_y, x, y },
                ts,
            );
            Self::push_locked(
                &mut g,
                RecordedInteractionKind::Scroll { scroll_y: next_y },
                ts.saturating_add(16),
            );
        }
    }

    /// 录制单次按键事件。
    pub fn record_key(&self, key: &str) {
        if key.is_empty() {
            return;
        }
        if let Ok(mut g) = self.inner.lock() {
            let ts = now_epoch_ms();
            let code = key_to_dom_code(key);
            Self::push_locked(
                &mut g,
                RecordedInteractionKind::KeyDown {
                    key: key.to_string(),
                    code,
                    ctrl: false,
                    alt: false,
                    meta: false,
                },
                ts,
            );
        }
    }

    /// 录制非敏感文本输入（如公开页面输入，截断上限 48 字符，附带自然节拍递增毫秒戳）。
    pub fn record_text_input(&self, text: &str) {
        if text.is_empty() {
            return;
        }
        if let Ok(mut g) = self.inner.lock() {
            let mut ts = now_epoch_ms();
            for (idx, ch) in text.chars().take(48).enumerate() {
                let s = ch.to_string();
                let code = key_to_dom_code(&s);
                let step = 55u64 + ((idx as u64 * 19) % 45);
                ts = ts.saturating_add(step);
                Self::push_locked(
                    &mut g,
                    RecordedInteractionKind::KeyDown {
                        key: s,
                        code,
                        ctrl: false,
                        alt: false,
                        meta: false,
                    },
                    ts,
                );
            }
        }
    }

    /// 录制敏感字段输入节拍（密码 / OTP / 卡密专用）：
    /// 仅记录按键节奏与脱敏占位键名，绝不在内存中留存任何明文凭据。
    pub fn record_masked_typing(&self, char_count: usize) {
        let count = char_count.min(32);
        if count == 0 {
            return;
        }
        if let Ok(mut g) = self.inner.lock() {
            let mut ts = now_epoch_ms();
            for idx in 0..count {
                let step = 65u64 + ((idx as u64 * 23) % 55);
                ts = ts.saturating_add(step);
                Self::push_locked(
                    &mut g,
                    RecordedInteractionKind::KeyDown {
                        key: "Process".to_string(),
                        code: "KeyA".to_string(),
                        ctrl: false,
                        alt: false,
                        meta: false,
                    },
                    ts,
                );
            }
            Self::push_locked(
                &mut g,
                RecordedInteractionKind::KeyDown {
                    key: "Tab".to_string(),
                    code: "Tab".to_string(),
                    ctrl: false,
                    alt: false,
                    meta: false,
                },
                ts.saturating_add(95),
            );
        }
    }

    /// 页面跳转/重置会话时清空事件缓冲。
    pub fn reset(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.events.clear();
            g.scroll_y = 0.0;
            g.last_epoch_ms = now_epoch_ms();
        }
    }

    /// 导出当前事件快照（按时间顺序）。
    pub fn snapshot(&self) -> Vec<RecordedInteractionEvent> {
        self.inner
            .lock()
            .map(|g| g.events.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.events.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_caps_at_256_events() {
        let rec = SessionInteractionRecorder::new("dev-1");
        for i in 0..310 {
            rec.record_pointer_move(100.0 + i as f64, 200.0);
        }
        let snap = rec.snapshot();
        assert_eq!(snap.len(), MAX_RECORDED_EVENTS);
        // 确认保留的是最新 256 条，且时间戳单调非递减。
        for w in snap.windows(2) {
            assert!(w[1].epoch_ms >= w[0].epoch_ms);
        }
        match &snap.last().unwrap().kind {
            RecordedInteractionKind::PointerMove { x, .. } => assert_eq!(*x, 409.0),
            other => panic!("unexpected last event: {other:?}"),
        }
    }

    #[test]
    fn masked_typing_never_retains_plaintext() {
        let rec = SessionInteractionRecorder::new("dev-2");
        rec.record_focus_and_click(480.0, 360.0);
        rec.record_masked_typing(10);
        let snap = rec.snapshot();
        // 5..=8 move + 1 click + 10 masked keydown + 1 Tab
        assert!((17..=20).contains(&snap.len()), "unexpected snap len: {}", snap.len());
        let serialized = format!("{snap:?}");
        assert!(!serialized.contains("Secret"));
        assert!(serialized.contains("Tab"));
    }

    #[test]
    fn scroll_and_reset_work() {
        let rec = SessionInteractionRecorder::new("dev-3");
        rec.record_scroll(120.0);
        assert_eq!(rec.len(), 2);
        rec.reset();
        assert!(rec.is_empty());
    }

    #[test]
    fn focus_and_click_uses_curved_variable_timing_trajectory() {
        use std::collections::HashSet;

        let rec = SessionInteractionRecorder::new("dev-4");
        rec.record_focus_and_click(620.0, 410.0);
        let snap = rec.snapshot();
        let moves: Vec<&RecordedInteractionEvent> = snap
            .iter()
            .filter(|e| matches!(e.kind, RecordedInteractionKind::PointerMove { .. }))
            .collect();
        assert!(
            (5..=8).contains(&moves.len()),
            "expected 5..=8 pointer moves, got {}",
            moves.len()
        );
        assert_eq!(snap.len(), moves.len() + 1);

        match &moves.last().unwrap().kind {
            RecordedInteractionKind::PointerMove { x, y, .. } => {
                assert_eq!((*x, *y), (620.0, 410.0));
            }
            other => panic!("unexpected last move: {other:?}"),
        }
        match &snap.last().unwrap().kind {
            RecordedInteractionKind::Click { x, y, button } => {
                assert_eq!((*x, *y, *button), (620.0, 410.0, 0));
            }
            other => panic!("unexpected final event: {other:?}"),
        }

        let move_deltas: Vec<u64> = moves
            .windows(2)
            .map(|w| {
                assert!(w[1].epoch_ms > w[0].epoch_ms);
                w[1].epoch_ms - w[0].epoch_ms
            })
            .collect();
        let unique_deltas: HashSet<u64> = move_deltas.iter().copied().collect();
        assert!(
            unique_deltas.len() >= 2,
            "pointer move intervals should not be constant: {move_deltas:?}"
        );
        let click_delay = snap.last().unwrap().epoch_ms - moves.last().unwrap().epoch_ms;
        assert!(
            (32..=78).contains(&click_delay),
            "click delay out of range: {click_delay}"
        );
    }
}
