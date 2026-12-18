// Draws the 1024x1024 app icon (teal tile, white padlock, "PQ") to the PNG path given as the first argument.
import AppKit

let size: CGFloat = 1024
let teal = NSColor(srgbRed: 0x0b / 255, green: 0x64 / 255, blue: 0x70 / 255, alpha: 1)
let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(size), pixelsHigh: Int(size), bitsPerSample: 8,
                           samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                           bytesPerRow: 0, bitsPerPixel: 0)!
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)

// macOS icon grid: 824pt tile centred in 1024.
teal.setFill()
NSBezierPath(roundedRect: NSRect(x: 100, y: 100, width: 824, height: 824), xRadius: 185, yRadius: 185).fill()

NSColor.white.setStroke()
let shackle = NSBezierPath()
shackle.lineWidth = 64
shackle.lineCapStyle = .round
shackle.move(to: NSPoint(x: 362, y: 520))
shackle.line(to: NSPoint(x: 362, y: 620))
shackle.appendArc(withCenter: NSPoint(x: 512, y: 620), radius: 150, startAngle: 180, endAngle: 0, clockwise: true)
shackle.line(to: NSPoint(x: 662, y: 520))
shackle.stroke()

NSColor.white.setFill()
NSBezierPath(roundedRect: NSRect(x: 272, y: 220, width: 480, height: 340), xRadius: 48, yRadius: 48).fill()

let text = "PQ" as NSString
let attrs: [NSAttributedString.Key: Any] = [.font: NSFont.systemFont(ofSize: 190, weight: .heavy), .foregroundColor: teal]
let ts = text.size(withAttributes: attrs)
text.draw(at: NSPoint(x: 512 - ts.width / 2, y: 390 - ts.height / 2), withAttributes: attrs)

NSGraphicsContext.current = nil
try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
