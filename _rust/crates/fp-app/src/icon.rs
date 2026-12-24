//! 32×32 应用 / 托盘图标：蓝色圆角方块 + 白色钥匙孔。

pub fn app_icon_pixels() -> Vec<u8> {
    let size = 32i32;
    let mut px = vec![0u8; (size * size * 4) as usize];

    for y in 0..size {
        for x in 0..size {
            if !inside_rounded(x, y, size, 7) {
                continue;
            }
            // 钥匙孔：圆形头 + 竖直柄
            let dx = x - 16;
            let dy = y - 13;
            let in_circle = dx * dx + dy * dy <= 25;
            let in_stem = (14..=17).contains(&x) && (15..=23).contains(&y);
            let (r, g, b) = if in_circle || in_stem {
                (255u8, 255u8, 255u8)
            } else {
                (37u8, 99u8, 235u8)
            };
            let i = ((y * size + x) * 4) as usize;
            px[i] = r;
            px[i + 1] = g;
            px[i + 2] = b;
            px[i + 3] = 255;
        }
    }
    px
}

fn inside_rounded(x: i32, y: i32, size: i32, radius: i32) -> bool {
    let max = size - 1;
    // 四角区域按圆判断，其余直接在内
    let cx = if x < radius {
        Some(radius)
    } else if x > max - radius {
        Some(max - radius)
    } else {
        None
    };
    let cy = if y < radius {
        Some(radius)
    } else if y > max - radius {
        Some(max - radius)
    } else {
        None
    };
    match (cx, cy) {
        (Some(cx), Some(cy)) => {
            let dx = x - cx;
            let dy = y - cy;
            dx * dx + dy * dy <= radius * radius
        }
        _ => true,
    }
}
