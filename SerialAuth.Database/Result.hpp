// Copyright (c) cqlsh
// Licensed under the SerialAuth License. See LICENSE in the repository root.

#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace SerialAuth::Database
{
    class Result
    {
    public:
        std::size_t RowCount() const;
        std::optional<std::string_view> Value(std::size_t row, std::size_t column) const;

    private:
        friend class Connection;

        bool AddRow(std::string_view row);

        std::string m_rows;
        std::vector<std::size_t> m_fields;
        std::size_t m_columnCount = 0;
        std::size_t m_rowCount = 0;
    };
}