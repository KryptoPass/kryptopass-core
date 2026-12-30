#pragma once

#include "rust/cxx.h"
#include <QtQml/QQmlEngine>

namespace kryptopass::icons
{
struct Source;

void install(QQmlEngine &engine, rust::Str name, rust::Box<Source> source);
}
