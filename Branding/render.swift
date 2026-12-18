// 由品牌源图生成 App 图标和界面用的透明 logo。源图须为白底。
//
// 用法（仓库根目录）：
//   out=$(mktemp -d)
//   swift Branding/render.swift Branding/keybridge-logo-source.png "$out"
//   iconutil -c icns -o Sources/KeyBridgeAgent/Resources/AppIcon.icns "$out/AppIcon.iconset"
//   cp "$out/KeyBridgeLogo.png" Branding/KeyBridgeLogo.png
import AppKit
import CoreGraphics
import ImageIO
import UniformTypeIdentifiers

let arguments = CommandLine.arguments
guard arguments.count == 3 else {
    FileHandle.standardError.write(Data("用法：render.swift <白底源图> <输出目录>\n".utf8))
    exit(2)
}
let output = URL(fileURLWithPath: arguments[2])
let sRGB = CGColorSpace(name: CGColorSpace.sRGB)!

struct Raster {
    var width: Int, height: Int
    var pixels: [UInt8]  // RGBA，预乘，第 0 行在最上方

    func image() -> CGImage {
        var copy = pixels
        let context = CGContext(data: &copy, width: width, height: height, bitsPerComponent: 8,
                                bytesPerRow: width * 4, space: sRGB,
                                bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
        return context.makeImage()!
    }
}

func load(_ path: String) -> Raster {
    guard let source = CGImageSourceCreateWithURL(URL(fileURLWithPath: path) as CFURL, nil),
          let image = CGImageSourceCreateImageAtIndex(source, 0, nil) else {
        fatalError("读不了源图：\(path)")
    }
    var raster = Raster(width: image.width, height: image.height,
                        pixels: [UInt8](repeating: 0, count: image.width * image.height * 4))
    raster.pixels.withUnsafeMutableBytes { buffer in
        let context = CGContext(data: buffer.baseAddress, width: image.width, height: image.height,
                                bitsPerComponent: 8, bytesPerRow: image.width * 4, space: sRGB,
                                bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
        let all = CGRect(x: 0, y: 0, width: image.width, height: image.height)
        context.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1))
        context.fill(all)
        context.draw(image, in: all)
    }
    return raster
}

func save(_ image: CGImage, _ name: String) {
    let url = output.appendingPathComponent(name)
    try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
    let destination = CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil)!
    CGImageDestinationAddImage(destination, image, nil)
    guard CGImageDestinationFinalize(destination) else { fatalError("写不了：\(url.path)") }
}

/// 与白色的距离：0 为纯白，品牌绿约 320。
func whiteDistance(_ p: ArraySlice<UInt8>) -> Double {
    let i = p.startIndex
    let r = 255 - Double(p[i]), g = 255 - Double(p[i + 1]), b = 255 - Double(p[i + 2])
    return (r * r + g * g + b * b).squareRoot()
}

/// 去掉 logo 外面的白底（从四边泛洪），保留 B 里面的白色；外缘的抗锯齿像素按与白色的距离换算透明度。
func cutOut(_ source: Raster) -> Raster {
    let w = source.width, h = source.height
    var distance = [Double](repeating: 0, count: w * h)
    for i in 0..<(w * h) { distance[i] = whiteDistance(source.pixels[(i * 4)..<(i * 4 + 4)]) }
    let nearWhite = 60.0
    var outside = [Bool](repeating: false, count: w * h)
    var queue: [Int] = []
    func seed(_ i: Int) { if !outside[i] && distance[i] < nearWhite { outside[i] = true; queue.append(i) } }
    for x in 0..<w { seed(x); seed((h - 1) * w + x) }
    for y in 0..<h { seed(y * w); seed(y * w + w - 1) }
    var head = 0
    while head < queue.count {
        let i = queue[head]; head += 1
        let x = i % w, y = i / w
        if x > 0 { seed(i - 1) }
        if x < w - 1 { seed(i + 1) }
        if y > 0 { seed(i - w) }
        if y < h - 1 { seed(i + w) }
    }
    // 外缘颜色是「品牌绿 × a + 白 × (1-a)」，用最深像素的距离作满值。
    let full = distance.max() ?? 1
    var result = source
    var minX = w, minY = h, maxX = 0, maxY = 0
    for y in 0..<h {
        for x in 0..<w {
            let i = y * w + x
            var alpha = 1.0
            if outside[i] {
                alpha = 0
            } else {
                var touchesOutside = false
                for dy in -2...2 {
                    for dx in -2...2 {
                        let nx = x + dx, ny = y + dy
                        if nx >= 0, nx < w, ny >= 0, ny < h, outside[ny * w + nx] { touchesOutside = true }
                    }
                }
                if touchesOutside { alpha = min(1, distance[i] / (full * 0.9)) }
            }
            let p = i * 4
            if alpha < 0.02 {
                result.pixels[p] = 0; result.pixels[p + 1] = 0; result.pixels[p + 2] = 0; result.pixels[p + 3] = 0
                continue
            }
            for c in 0..<3 {
                // 去掉与白底的混合，再按预乘写回。
                let observed = Double(source.pixels[p + c])
                let color = max(0, min(255, (observed - (1 - alpha) * 255) / alpha))
                result.pixels[p + c] = UInt8((color * alpha).rounded())
            }
            result.pixels[p + 3] = UInt8((alpha * 255).rounded())
            minX = min(minX, x); maxX = max(maxX, x); minY = min(minY, y); maxY = max(maxY, y)
        }
    }
    // 裁到 logo 的外接框。
    let cw = maxX - minX + 1, ch = maxY - minY + 1
    var cropped = Raster(width: cw, height: ch, pixels: [UInt8](repeating: 0, count: cw * ch * 4))
    for y in 0..<ch {
        let from = ((minY + y) * w + minX) * 4
        cropped.pixels.replaceSubrange((y * cw * 4)..<((y + 1) * cw * 4),
                                       with: result.pixels[from..<(from + cw * 4)])
    }
    return cropped
}

func render(width: Int, height: Int, _ draw: (CGContext) -> Void) -> CGImage {
    let context = CGContext(data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: 0,
                            space: sRGB, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    context.interpolationQuality = .high
    draw(context)
    return context.makeImage()!
}

/// macOS 图标的圆角方形（超椭圆近似连续圆角）。
func squircle(in rect: CGRect, exponent: Double = 5) -> CGPath {
    let path = CGMutablePath()
    let a = rect.width / 2, b = rect.height / 2
    for step in 0...720 {
        let t = Double(step) / 720 * 2 * .pi
        let c = cos(t), s = sin(t)
        let x = rect.midX + a * (c < 0 ? -1 : 1) * pow(abs(c), 2 / exponent)
        let y = rect.midY + b * (s < 0 ? -1 : 1) * pow(abs(s), 2 / exponent)
        if step == 0 { path.move(to: CGPoint(x: x, y: y)) } else { path.addLine(to: CGPoint(x: x, y: y)) }
    }
    path.closeSubpath()
    return path
}

let logo = cutOut(load(arguments[1])).image()

// 界面用 logo：高 256 像素，透明底。
let uiHeight = 256
let uiWidth = Int((Double(logo.width) / Double(logo.height) * Double(uiHeight)).rounded())
save(render(width: uiWidth, height: uiHeight) { $0.draw(logo, in: CGRect(x: 0, y: 0, width: uiWidth, height: uiHeight)) },
     "KeyBridgeLogo.png")

// App 图标：1024 画布上 824 的白色圆角方形（Apple 图标网格），带浅阴影，logo 居中占约六成。
let master = render(width: 1024, height: 1024) { context in
    let body = CGRect(x: 100, y: 100, width: 824, height: 824)
    let shape = squircle(in: body)
    context.saveGState()
    context.setShadow(offset: CGSize(width: 0, height: -10), blur: 24,
                      color: CGColor(red: 0, green: 0, blue: 0, alpha: 0.28))
    context.addPath(shape)
    context.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1))
    context.fillPath()
    context.restoreGState()
    context.saveGState()
    context.addPath(shape)
    context.clip()
    let gradient = CGGradient(colorsSpace: sRGB, colors: [
        CGColor(red: 1, green: 1, blue: 1, alpha: 1),
        CGColor(red: 0.925, green: 0.94, blue: 0.95, alpha: 1),
    ] as CFArray, locations: [0, 1])!
    context.drawLinearGradient(gradient, start: CGPoint(x: 512, y: body.maxY), end: CGPoint(x: 512, y: body.minY), options: [])
    context.restoreGState()
    context.addPath(shape)
    context.setStrokeColor(CGColor(red: 0, green: 0, blue: 0, alpha: 0.08))
    context.setLineWidth(2)
    context.strokePath()
    let logoHeight = 824 * 0.6
    let logoWidth = logoHeight * Double(logo.width) / Double(logo.height)
    context.draw(logo, in: CGRect(x: 512 - logoWidth / 2, y: 512 - logoHeight / 2, width: logoWidth, height: logoHeight))
}
for (points, scales) in [(16, [1, 2]), (32, [1, 2]), (128, [1, 2]), (256, [1, 2]), (512, [1, 2])] {
    for scale in scales {
        let size = points * scale
        let name = "AppIcon.iconset/icon_\(points)x\(points)\(scale == 2 ? "@2x" : "").png"
        save(render(width: size, height: size) { $0.draw(master, in: CGRect(x: 0, y: 0, width: size, height: size)) }, name)
    }
}
print("输出：\(output.path)")
