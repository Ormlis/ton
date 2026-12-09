#include "block/block-parse.h"
#include "block/neighbor-refs.h"
#include "vm/dict.h"
#include "vm/excno.hpp"

namespace block {

static bool valid_neighbor_ref(const ton::BlockIdExt& id) {
  return id.is_valid_full() && id.id.workchain == ton::basechainId && id.seqno() != 0;
}

bool pack_neighbor_refs(const NeighborRefs& refs, td::Ref<vm::Cell>& root) {
  if (refs.size() > max_neighbor_refs) {
    return false;
  }
  vm::Dictionary dict{96};
  for (const auto& [shard, id] : refs) {
    if (shard != id.shard_full() || !valid_neighbor_ref(id)) {
      return false;
    }
    td::BitArray<96> key;
    key.bits().store_int(shard.workchain, 32);
    (key.bits() + 32).store_uint(shard.shard, 64);
    vm::CellBuilder value;
    if (!tlb::t_BlockIdExt.pack(value, id) || !dict.set_builder(key, value, vm::Dictionary::SetMode::Add)) {
      return false;
    }
  }
  root = dict.get_root_cell();
  return true;
}

bool unpack_neighbor_refs(td::Ref<vm::Cell> root, NeighborRefs& refs) {
  NeighborRefs decoded;
  if (root.is_null()) {
    refs.clear();
    return true;
  }
  try {
    vm::Dictionary dict{std::move(root), 96};
    if (!dict.check_for_each([&](td::Ref<vm::CellSlice> value, td::ConstBitPtr key, int) {
          ton::BlockIdExt id;
          if (decoded.size() == max_neighbor_refs || !tlb::t_BlockIdExt.unpack(value.write(), id) ||
              !value->empty_ext() || !valid_neighbor_ref(id) || key.get_int(32) != id.id.workchain ||
              (key + 32).get_uint(64) != id.id.shard) {
            return false;
          }
          return decoded.emplace(id.shard_full(), id).second;
        })) {
      return false;
    }
  } catch (const vm::VmError&) {
    return false;
  } catch (const vm::VmVirtError&) {
    return false;
  }
  refs = std::move(decoded);
  return true;
}

}  // namespace block
