#include "kp-icons/provider.h"

#include "kp-icons/src/qt.cxx.h"

#include <QImage>
#include <QQuickAsyncImageProvider>
#include <QQuickImageResponse>
#include <QQuickTextureFactory>
#include <QRunnable>
#include <QThread>
#include <QThreadPool>

#include <algorithm>
#include <atomic>
#include <cstring>

namespace kryptopass::icons
{
namespace
{
// When QML gives no `sourceSize`.
constexpr int kSide = 128;
constexpr int kLargestSide = 1024;

QImage toImage(const Drawn &drawn)
{
    const qsizetype line = qsizetype(drawn.width) * 4;
    if (drawn.width == 0 || drawn.rgba.size() != std::size_t(line) * drawn.height)
        return {};
    QImage image(int(drawn.width), int(drawn.height), QImage::Format_RGBA8888_Premultiplied);
    for (int y = 0; y < image.height(); ++y)
        std::memcpy(image.scanLine(y), drawn.rgba.data() + line * y, std::size_t(line));
    return image;
}

class Response final : public QQuickImageResponse, public QRunnable
{
public:
    Response(const Source &source, const QString &path, QSize size)
        : source_(source)
        , path_(path.toUtf8())
    {
        const int side = std::max(size.width(), size.height());
        side_ = side > 0 ? std::min(side, kLargestSide) : kSide;
        // Qt deletes it as a response.
        setAutoDelete(false);
    }

    void run() override
    {
        if (!canceled_)
            image_ = toImage(source_.draw(rust::Str(path_.constData(), std::size_t(path_.size())), std::uint32_t(side_)));
        // Qt may delete this after the signal: nothing goes below.
        Q_EMIT finished();
    }

    void cancel() override
    {
        canceled_ = true;
    }

    QQuickTextureFactory *textureFactory() const override
    {
        return QQuickTextureFactory::textureFactoryForImage(image_);
    }

    QString errorString() const override
    {
        return image_.isNull() ? QStringLiteral("No icon yet") : QString();
    }

private:
    const Source &source_;
    const QByteArray path_;
    int side_ = kSide;
    std::atomic_bool canceled_ = false;
    QImage image_;
};

class Provider final : public QQuickAsyncImageProvider
{
public:
    explicit Provider(rust::Box<Source> source)
        : source_(std::move(source))
    {
        // Its own threads, so that a long list does not delay the rest of Qt.
        pool_.setMaxThreadCount(std::clamp(QThread::idealThreadCount() / 2, 1, 4));
    }

    ~Provider() override
    {
        pool_.waitForDone();
    }

    QQuickImageResponse *requestImageResponse(const QString &id, const QSize &requestedSize) override
    {
        auto *response = new Response(*source_, id, requestedSize);
        pool_.start(response);
        return response;
    }

private:
    const rust::Box<Source> source_;
    QThreadPool pool_;
};
}

void install(QQmlEngine &engine, rust::Str name, rust::Box<Source> source)
{
    engine.addImageProvider(QString::fromUtf8(name.data(), qsizetype(name.size())), new Provider(std::move(source)));
}
}
