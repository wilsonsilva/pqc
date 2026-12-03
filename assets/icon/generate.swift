// Draws the pqc icons as vectors and writes them as PNGs.
// Run from the repo root: swift assets/icon/generate.swift
//
// The mark is a padlock whose keyhole is an orbit: post-quantum locks. It is drawn in a
// 36×36 grid (y down), the menu-bar icon's pixel size at 18 pt @2x.

import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

let outDir = URL(fileURLWithPath: CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "assets/icon")

// MARK: - Geometry (36-unit grid, y down)

let gap: CGFloat = 1.6             // knockout around the status dot

struct Style {
    var stroke: CGFloat
    var transform: CGAffineTransform   // applied to the mark's paths, not to the stroke width
    var dotCenter: CGPoint
    var dotRadius: CGFloat
}

/// Maps the grid point `from` to `to`, scaling by `s` around it.
func scaled(_ s: CGFloat, from: CGPoint, to: CGPoint) -> CGAffineTransform {
    CGAffineTransform(translationX: to.x, y: to.y).scaledBy(x: s, y: s).translatedBy(x: -from.x, y: -from.y)
}

let appStyle = Style(stroke: 2.8, transform: .identity, dotCenter: .zero, dotRadius: 0)

// Lighter and a little smaller in the menu bar, status dot tucked into the bottom-left corner.
let menuStyle = Style(stroke: 2.4, transform: scaled(0.9, from: CGPoint(x: 18, y: 18), to: CGPoint(x: 19.5, y: 17.5)),
                      dotCenter: CGPoint(x: 6.5, y: 29.5), dotRadius: 4.0)

/// Shackle and body.
func lockPath() -> CGPath {
    let p = CGMutablePath()
    // Shackle: two legs joined by a half circle.
    p.move(to: CGPoint(x: 11.5, y: 16))
    p.addLine(to: CGPoint(x: 11.5, y: 11))
    p.addArc(center: CGPoint(x: 18, y: 11), radius: 6.5, startAngle: .pi, endAngle: 0, clockwise: false)
    p.addLine(to: CGPoint(x: 24.5, y: 16))
    // Body
    p.addRoundedRect(in: CGRect(x: 7.5, y: 16, width: 21, height: 16), cornerWidth: 3.5, cornerHeight: 3.5)
    return p
}

/// The orbit inside the body: a tilted ellipse around a nucleus.
func orbitPath() -> CGPath {
    var t = CGAffineTransform(translationX: 18, y: 24).rotated(by: -.pi / 6)
    return CGPath(ellipseIn: CGRect(x: -6, y: -2.6, width: 12, height: 5.2), transform: &t)
}

let nucleus = CGRect(x: 18 - 1.6, y: 24 - 1.6, width: 3.2, height: 3.2)

// MARK: - Drawing

func makeContext(_ w: Int, _ h: Int) -> CGContext {
    let ctx = CGContext(data: nil, width: w, height: h, bitsPerComponent: 8, bytesPerRow: 0,
                        space: CGColorSpace(name: CGColorSpace.sRGB)!,
                        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    // y down
    ctx.translateBy(x: 0, y: CGFloat(h))
    ctx.scaleBy(x: 1, y: -1)
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)
    return ctx
}

func color(_ hex: UInt32, _ a: CGFloat = 1) -> CGColor {
    CGColor(srgbRed: CGFloat((hex >> 16) & 0xFF) / 255, green: CGFloat((hex >> 8) & 0xFF) / 255,
            blue: CGFloat(hex & 0xFF) / 255, alpha: a)
}

/// Draws the mark in grid units into `ctx` (already transformed to the grid).
func drawMark(_ ctx: CGContext, _ ink: CGColor, dot: CGColor?, style st: Style = appStyle) {
    var t = st.transform
    ctx.setStrokeColor(ink)
    ctx.setFillColor(ink)
    ctx.setLineWidth(st.stroke)
    ctx.addPath(lockPath().copy(using: &t)!)
    ctx.strokePath()
    ctx.setLineWidth(st.stroke * 0.6)
    ctx.addPath(orbitPath().copy(using: &t)!)
    ctx.strokePath()
    ctx.addPath(CGPath(ellipseIn: nucleus, transform: &t))
    ctx.fillPath()

    guard let dot else { return }
    let (c, r) = (st.dotCenter, st.dotRadius)
    ctx.setBlendMode(.clear)
    ctx.fillEllipse(in: CGRect(x: c.x - r - gap, y: c.y - r - gap, width: 2 * (r + gap), height: 2 * (r + gap)))
    ctx.setBlendMode(.normal)
    ctx.setFillColor(dot)
    ctx.fillEllipse(in: CGRect(x: c.x - r, y: c.y - r, width: 2 * r, height: 2 * r))
}

func write(_ ctx: CGContext, _ name: String) {
    let url = outDir.appendingPathComponent(name)
    let dest = CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil)!
    CGImageDestinationAddImage(dest, ctx.makeImage()!, nil)
    precondition(CGImageDestinationFinalize(dest), "failed to write \(name)")
    print(url.path)
}

// MARK: - Menu bar

// Apple system colours, light and dark variants.
let states: [(String, UInt32, UInt32)] = [
    ("pass", 0x34C759, 0x30D158),
    ("fail", 0xFF9500, 0xFF9F0A),
    ("unknown", 0x8E8E93, 0x98989D),
]
// Ink matches the system's own menu-bar glyphs.
let inks: [(String, CGColor)] = [("light", color(0x000000, 0.85)), ("dark", color(0xFFFFFF))]

for scale in [2, 1] {
    let px = 18 * scale
    let suffix = scale == 2 ? "" : "@1x"
    for (appearance, ink) in inks {
        for (state, lightDot, darkDot) in states {
            let ctx = makeContext(px, px)
            ctx.scaleBy(x: CGFloat(px) / 36, y: CGFloat(px) / 36)
            drawMark(ctx, ink, dot: color(appearance == "light" ? lightDot : darkDot), style: menuStyle)
            write(ctx, "menubar-\(state)-\(appearance)\(suffix).png")
        }
        let ctx = makeContext(px, px)
        ctx.scaleBy(x: CGFloat(px) / 36, y: CGFloat(px) / 36)
        drawMark(ctx, ink, dot: nil, style: menuStyle)
        write(ctx, "menubar-mark-\(appearance)\(suffix).png")
    }
}

// MARK: - App icon (1024, macOS rounded-rect grid: 824 body, 100 margin)

do {
    let size = 1024
    let ctx = makeContext(size, size)
    let body = CGRect(x: 100, y: 100, width: 824, height: 824)
    let shape = CGPath(roundedRect: body, cornerWidth: 186, cornerHeight: 186, transform: nil)

    // Drop shadow under the body
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -12), blur: 28, color: color(0x000000, 0.35))
    ctx.addPath(shape)
    ctx.setFillColor(color(0x0F2E2B))
    ctx.fillPath()
    ctx.restoreGState()

    // Body gradient: deep navy to ink
    ctx.saveGState()
    ctx.addPath(shape)
    ctx.clip()
    let bg = CGGradient(colorsSpace: CGColorSpace(name: CGColorSpace.sRGB),
                        colors: [color(0x2E7D6B), color(0x0B2A2A)] as CFArray, locations: [0, 1])!
    ctx.drawLinearGradient(bg, start: CGPoint(x: 512, y: 100), end: CGPoint(x: 512, y: 924), options: [])
    // Soft glass glow from the top
    let glow = CGGradient(colorsSpace: CGColorSpace(name: CGColorSpace.sRGB),
                          colors: [color(0xFFFFFF, 0.18), color(0xFFFFFF, 0)] as CFArray, locations: [0, 1])!
    ctx.drawRadialGradient(glow, startCenter: CGPoint(x: 512, y: 60), startRadius: 0,
                           endCenter: CGPoint(x: 512, y: 60), endRadius: 620, options: [])
    ctx.restoreGState()

    // Glass rim: bright at the top, fading down
    ctx.saveGState()
    ctx.addPath(shape)
    ctx.setLineWidth(6)
    ctx.replacePathWithStrokedPath()
    ctx.clip()
    let rim = CGGradient(colorsSpace: CGColorSpace(name: CGColorSpace.sRGB),
                         colors: [color(0xFFFFFF, 0.45), color(0xFFFFFF, 0.05)] as CFArray, locations: [0, 1])!
    ctx.drawLinearGradient(rim, start: CGPoint(x: 512, y: 100), end: CGPoint(x: 512, y: 924), options: [])
    ctx.restoreGState()

    // Mark on its own layer, then composited with a shadow.
    let mark = makeContext(size, size)
    // Mark's visual bounds in the grid are about x 6–30, y 3–33.5.
    let unit: CGFloat = 19
    let cx: CGFloat = 18, cy: CGFloat = 18.25
    mark.translateBy(x: 512 - cx * unit, y: 512 - cy * unit)
    mark.scaleBy(x: unit, y: unit)
    drawMark(mark, color(0xFFFFFF), dot: nil)
    let markImage = mark.makeImage()!

    ctx.saveGState()
    // makeImage is y-up; draw it in device space.
    ctx.scaleBy(x: 1, y: -1)
    ctx.translateBy(x: 0, y: -CGFloat(size))
    ctx.setShadow(offset: CGSize(width: 0, height: -10), blur: 24, color: color(0x000000, 0.4))
    ctx.draw(markImage, in: CGRect(x: 0, y: 0, width: size, height: size))
    ctx.restoreGState()

    write(ctx, "app-icon-1024.png")
}
