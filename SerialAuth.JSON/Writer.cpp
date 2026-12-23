// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#include "SerialAuth.JSON/Writer.hpp"

#include <cstddef>
#include <initializer_list>
#include <string>
#include <string_view>

#include "SerialAuth.JSON/Escape.hpp"

namespace SerialAuth::JSON
{
    namespace
    {
        constexpr std::size_t TypicalSize = 256;
    }

    std::string Writer::WriteObject(std::initializer_list<Field> fields)
    {
        std::string output = "{";
        output.reserve(TypicalSize);

        for (const auto& [name, value] : fields)
        {
            if (!value)
            {
                continue;
            }

            output += output == "{" ? "\"" : ", \"";
            output += name;
            output += "\": \"";

            std::string_view rest = *value;
            std::size_t plain = Escape::Find(rest);

            while (plain < rest.size())
            {
                output += rest.substr(0, plain);
                output += Escape::Encode(rest[plain]);

                rest.remove_prefix(plain + 1);
                plain = Escape::Find(rest);
            }

            output += rest;
            output += '"';
        }

        output += '}';
        return output;
    }
}