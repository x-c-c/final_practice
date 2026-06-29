#pragma once
#include <cstdint>
#include <cstddef>
#include <cstring>

void init_prng(const uint8_t* key);	// Инициализация генератора от ключа произвольной длины
uint64_t prng(int bits);							// Генерация псевдослучайного числа длиной bits бит (не более 64 бит)
void wipe_memory(volatile void* ptr, size_t size);	// Очистка памяти (затирание случайными байтами, генерируемыми prng)
