// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <memory>
#include <type_traits>

namespace SerialAuth::Crypto
{
    template <typename TObject, auto Free>
    using Pointer = std::unique_ptr<TObject, std::integral_constant<decltype(Free), Free>>;
}