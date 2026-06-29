#pragma once
#include <cstdint>

extern const uint8_t S_BOX[8][16];							// S-блоки (8 таблиц по 16 значений)
uint32_t substitution(uint32_t input);						// подстановка для 32-битного слова
uint32_t g_function(uint32_t a, uint32_t k);				// функция g - преобразование правой половины в раунде
void feistel_round(uint32_t& a1, uint32_t& a0, uint32_t k); // один раунд сети Фейстеля

void generate_round_keys(const uint32_t key[8], volatile uint32_t round_keys[32]);				// генерация раундовых ключей из 256-битного мастер-ключа

void encrypt_block(uint32_t& a1, uint32_t& a0, const volatile uint32_t round_keys[32]);	// шифрование 64-битного блока
void decrypt_block(uint32_t& a1, uint32_t& a0, const volatile uint32_t round_keys[32]);	// расшифрование 64-битного блока
