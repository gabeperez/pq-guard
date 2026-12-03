// Generates AppIcon.iconset PNGs: a dark plate with a green shield and a check mark.
// Usage: swift make_icon.swift <output-iconset-dir>
import AppKit

func render(_ size: Int) -> Data {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size,
        bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
        colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    rep.size = NSSize(width: size, height: size)
    NSGraphicsContext.saveGraphicsState()
    let ctx = NSGraphicsContext(bitmapImageRep: rep)!
    NSGraphicsContext.current = ctx
    let cg = ctx.cgContext
    let S = CGFloat(size)
    cg.clear(CGRect(x: 0, y: 0, width: S, height: S))

    let margin = S * 0.095
    let rect = CGRect(x: margin, y: margin, width: S - 2 * margin, height: S - 2 * margin)
    let plate = CGPath(roundedRect: rect, cornerWidth: rect.width * 0.2237, cornerHeight: rect.width * 0.2237, transform: nil)
    cg.saveGState()
    cg.addPath(plate); cg.clip()
    let cs = CGColorSpaceCreateDeviceRGB()
    let bg = CGGradient(colorsSpace: cs, colors: [
        CGColor(red: 0.11, green: 0.14, blue: 0.19, alpha: 1),
        CGColor(red: 0.04, green: 0.05, blue: 0.08, alpha: 1)] as CFArray, locations: [0, 1])!
    cg.drawLinearGradient(bg, start: CGPoint(x: 0, y: S), end: CGPoint(x: 0, y: 0), options: [])

    // Shield: flat top with rounded shoulders, sides curving to a point.
    let w = rect.width * 0.54, h = rect.height * 0.62
    let cx = rect.midX, top = rect.midY + h * 0.52, bottom = rect.midY - h * 0.48
    let left = cx - w / 2, right = cx + w / 2
    let shield = CGMutablePath()
    shield.move(to: CGPoint(x: cx, y: top))
    shield.addCurve(to: CGPoint(x: right, y: top - h * 0.12), control1: CGPoint(x: cx + w * 0.22, y: top), control2: CGPoint(x: right, y: top - h * 0.03))
    shield.addCurve(to: CGPoint(x: cx, y: bottom), control1: CGPoint(x: right, y: top - h * 0.62), control2: CGPoint(x: cx + w * 0.22, y: bottom + h * 0.10))
    shield.addCurve(to: CGPoint(x: left, y: top - h * 0.12), control1: CGPoint(x: cx - w * 0.22, y: bottom + h * 0.10), control2: CGPoint(x: left, y: top - h * 0.62))
    shield.addCurve(to: CGPoint(x: cx, y: top), control1: CGPoint(x: left, y: top - h * 0.03), control2: CGPoint(x: cx - w * 0.22, y: top))
    shield.closeSubpath()

    cg.saveGState()
    cg.addPath(shield); cg.clip()
    let fg = CGGradient(colorsSpace: cs, colors: [
        CGColor(red: 0.30, green: 0.86, blue: 0.52, alpha: 1),
        CGColor(red: 0.10, green: 0.62, blue: 0.36, alpha: 1)] as CFArray, locations: [0, 1])!
    cg.drawLinearGradient(fg, start: CGPoint(x: 0, y: top), end: CGPoint(x: 0, y: bottom), options: [])
    cg.restoreGState()

    cg.setStrokeColor(CGColor(red: 0.04, green: 0.08, blue: 0.06, alpha: 0.9))
    cg.setLineWidth(rect.width * 0.06)
    cg.setLineCap(.round); cg.setLineJoin(.round)
    cg.move(to: CGPoint(x: cx - w * 0.22, y: rect.midY + h * 0.02))
    cg.addLine(to: CGPoint(x: cx - w * 0.04, y: rect.midY - h * 0.15))
    cg.addLine(to: CGPoint(x: cx + w * 0.24, y: rect.midY + h * 0.20))
    cg.strokePath()
    cg.restoreGState()

    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}

let out = CommandLine.arguments[1]
for (name, px) in [("16x16", 16), ("16x16@2x", 32), ("32x32", 32), ("32x32@2x", 64), ("128x128", 128),
                   ("128x128@2x", 256), ("256x256", 256), ("256x256@2x", 512), ("512x512", 512), ("512x512@2x", 1024)] {
    try! render(px).write(to: URL(fileURLWithPath: "\(out)/icon_\(name).png"))
}
