// Draws the DMG window background: an arrow from the app icon to Applications, and one line of instructions.
// Usage: swift make_dmg_background.swift <out.png> <scale>   (scale 1 → 640×480, 2 → 1280×960)
// Instructions sit at the top: current Finder shows a toolbar and status bar in DMG windows even when
// asked not to, which hides the bottom of the window.
import AppKit

let args = CommandLine.arguments
let out = URL(fileURLWithPath: args[1])
let scale = CGFloat(Double(args[2]) ?? 1)
let W: CGFloat = 640, H: CGFloat = 480
// Icon centers as dmg_settings.py places them (Finder coordinates: origin top-left).
let appX: CGFloat = 170, appsX: CGFloat = 470, iconY: CGFloat = 200

let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(W * scale), pixelsHigh: Int(H * scale),
    bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
    colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
rep.size = NSSize(width: W, height: H)
NSGraphicsContext.saveGraphicsState()
let ctx = NSGraphicsContext(bitmapImageRep: rep)!
NSGraphicsContext.current = ctx
let cg = ctx.cgContext
func y(_ top: CGFloat) -> CGFloat { H - top }  // Finder's top-left to Core Graphics' bottom-left

// Warm off-white, with a faint lighter pane behind the two icons.
cg.setFillColor(CGColor(red: 0.955, green: 0.953, blue: 0.945, alpha: 1))
cg.fill(CGRect(x: 0, y: 0, width: W, height: H))
let pane = CGRect(x: 40, y: y(320), width: W - 80, height: 225)
cg.addPath(CGPath(roundedRect: pane, cornerWidth: 22, cornerHeight: 22, transform: nil))
cg.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 0.75))
cg.fillPath()
cg.addPath(CGPath(roundedRect: pane.insetBy(dx: 0.5, dy: 0.5), cornerWidth: 22, cornerHeight: 22, transform: nil))
cg.setStrokeColor(CGColor(red: 0, green: 0, blue: 0, alpha: 0.06))
cg.setLineWidth(1)
cg.strokePath()

// Arrow: a gentle arc between the icons, in the app's green.
let green = CGColor(red: 0.16, green: 0.62, blue: 0.33, alpha: 1)
let start = CGPoint(x: appX + 78, y: y(iconY))
let end = CGPoint(x: appsX - 80, y: y(iconY))
let control = CGPoint(x: (start.x + end.x) / 2, y: y(iconY) + 26)
let size: CGFloat = 14
let tangent = CGVector(dx: end.x - control.x, dy: end.y - control.y)
let tlen = (tangent.dx * tangent.dx + tangent.dy * tangent.dy).squareRoot()
let ux = tangent.dx / tlen, uy = tangent.dy / tlen
let base = CGPoint(x: end.x - ux * size * 0.8, y: end.y - uy * size * 0.8)
let arc = CGMutablePath()
arc.move(to: start)
arc.addQuadCurve(to: base, control: control)
cg.addPath(arc)
cg.setStrokeColor(green)
cg.setLineWidth(3)
cg.setLineCap(.round)
cg.setLineDash(phase: 0, lengths: [1, 9])
cg.strokePath()
cg.setLineDash(phase: 0, lengths: [])
// Arrowhead along the curve's final direction, its base where the dots end.
let head = CGMutablePath()
head.move(to: end)
head.addLine(to: CGPoint(x: end.x - ux * size - uy * size * 0.62, y: end.y - uy * size + ux * size * 0.62))
head.addLine(to: CGPoint(x: end.x - ux * size + uy * size * 0.62, y: end.y - uy * size - ux * size * 0.62))
head.closeSubpath()
cg.addPath(head)
cg.setFillColor(green)
cg.fillPath()

// Instructions above the pane.
func text(_ s: String, size: CGFloat, weight: NSFont.Weight, color: NSColor, top: CGFloat) {
    let para = NSMutableParagraphStyle(); para.alignment = .center
    let attrs: [NSAttributedString.Key: Any] = [.font: NSFont.systemFont(ofSize: size, weight: weight),
                                                .foregroundColor: color, .paragraphStyle: para]
    let str = NSAttributedString(string: s, attributes: attrs)
    let h = str.size().height
    str.draw(in: CGRect(x: 0, y: y(top) - h, width: W, height: h))
}
text("Drag Quantum Guard into Applications", size: 15, weight: .semibold,
     color: NSColor(red: 0.12, green: 0.13, blue: 0.15, alpha: 1), top: 26)
text("Then open it from Applications. The setup guide starts on its own.", size: 12, weight: .regular,
     color: NSColor(red: 0.36, green: 0.37, blue: 0.40, alpha: 1), top: 50)

NSGraphicsContext.restoreGraphicsState()
try! rep.representation(using: .png, properties: [:])!.write(to: out)
