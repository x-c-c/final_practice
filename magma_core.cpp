// magma_core.cpp - реализация общих криптографических функций
#include <cstdint>
#include "magma_core.h"

//================================================================================
//								change table later
//================================================================================
// S-блоки 8 таблиц по 16 значений
const uint8_t S_BOX[8][16] =
{
	{12, 4, 6, 2,10, 5,11, 9,14, 8,13, 7, 0, 3,15, 1},
	{ 6, 8, 2, 3, 9,10, 5,12, 1,14, 4, 7,11,13, 0,15},
	{11, 3, 5, 8, 2,15,10,13,14, 1, 7, 4,12, 9, 6, 0},
	{12, 8, 2, 1,13, 4,15, 6, 7, 0,10, 5, 3,14, 9,11},
	{ 7,15, 5,10, 8, 1, 6,13, 0, 9, 3,14,11, 4, 2,12},
	{ 5,13,15, 6, 9, 2,12,10,11, 7, 8, 1, 4, 3,14, 0},
	{ 8,14, 2, 5, 6, 9, 1,12,15, 4,11, 0,13,10, 3, 7},
	{ 1, 7,14,13, 0, 5, 8, 3, 4,15,10, 6, 9,12,11, 2}
};
//================================================================================


// подстановка для 32-битного слова
uint32_t substitution(uint32_t input)
{
	uint32_t result = 0;
	for (int i = 0; i < 8; ++i)
	{
		uint8_t tetrad = (input >> (4 * i)) & 0x0F;	// выделяем i-ю тетраду
		uint8_t replaced = S_BOX[i][tetrad];		// заменяем по таблице
		result |= static_cast<uint32_t>(replaced) << (4 * i);
	}
	return result;
}

// функция g - преобразование правой половины в раунде
uint32_t g_function(uint32_t a, uint32_t k)
{
	uint32_t sum = a + k;				// сложение по модулю 2^32
	uint32_t sub = substitution(sum);	// подстановка
	return (sub << 11) | (sub >> 21);	// циклический сдвиг влево на 11
}

// один раунд сети Фейстеля
void feistel_round(uint32_t& a1, uint32_t& a0, uint32_t k)
{
	uint32_t old_a0 = a0;
	a0 = a1 ^ g_function(a0, k);
	a1 = old_a0;
}

// шифрование 64-битного блока (принимает массив раундовых ключей с volatile)
void encrypt_block(uint32_t& a1, uint32_t& a0, const volatile uint32_t round_keys[32])
{
	for (int i = 0; i < 32; ++i)
		feistel_round(a1, a0, round_keys[i]);
}

// расшифрование 64-битного блока (принимает массив раундовых ключей с volatile)
void decrypt_block(uint32_t& a1, uint32_t& a0, const volatile uint32_t round_keys[32])
{
	for (int i = 31; i >= 0; --i)
		feistel_round(a1, a0, round_keys[i]);
}
void generate_round_keys(const uint32_t key[8], volatile uint32_t round_keys[32])
{
    for (int i = 0; i < 24; ++i)
    {
        round_keys[i] = key[i % 8];
    }
    for (int i = 24; i < 32; ++i)
    {
        round_keys[i] = key[7 - (i % 8)];
    }
}
