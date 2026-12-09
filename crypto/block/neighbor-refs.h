#pragma once

#include <map>

#include "ton/ton-types.h"
#include "vm/cells.h"

namespace block {

using NeighborRefs = std::map<ton::ShardIdFull, ton::BlockIdExt>;
inline constexpr std::size_t max_neighbor_refs = 32;

bool pack_neighbor_refs(const NeighborRefs& refs, td::Ref<vm::Cell>& root);
bool unpack_neighbor_refs(td::Ref<vm::Cell> root, NeighborRefs& refs);

}  // namespace block
