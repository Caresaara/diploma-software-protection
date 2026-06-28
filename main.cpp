#include <iostream>
#include <windows.h>
#include <intrin.h>
#include <string>
#include <vector>

//Простейшая хеш-функция на основе FNV-1a
unsigned int CalcChecksum(const void* data, size_t size)
{
	unsigned int hash = 0x811C9DC5; // FNV offset basic
	const unsigned char* bytes = static_cast<const unsigned char*>(data);
	for (size_t i = 0; i < size; ++i)
	{
		hash ^= bytes[i];
		hash *= 0x01000193; // FNV prime
	}
	return hash;
}

//XOR дешифрование
std::string decryptBytes(const std::vector<unsigned char>& data, char key)
{
	std::string output;
	for (size_t i = 0; i < data.size(); i++)
	{
		output += (char)(data[i] ^ key);
	}
	return output;
}
//Функция проверки аппаратных точек останова (hardware breakpoints)
bool IsHardwareBreakpointSet()
{
	CONTEXT ctx = {};
	ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;

	if (!GetThreadContext(GetCurrentThread(), &ctx))
	{
		return false; // не удалось получить контекс - считаем за чисто
	}
	// проверка Dr0-Dr3 и активные флаги в Dr7
	// флаги: биты 0-2-4-6 - если установлены, регистр установлен
	// если любой Dr0-Dr3 не 0, то и в соответствующий бит в Dr7 включен, то считаем брейкпоинт есть
	bool bpDetected = false;
	if (ctx.Dr0 != 0 && (ctx.Dr7 & 0x1)) bpDetected = true;
	if (ctx.Dr1 != 0 && (ctx.Dr7 & 0x4)) bpDetected = true;
	if (ctx.Dr2 != 0 && (ctx.Dr7 & 0x10)) bpDetected = true;
	if (ctx.Dr3 != 0 && (ctx.Dr7 & 0x40)) bpDetected = true;

	return bpDetected;
}

//Функция, которую измеряем
__attribute__((noinline)) int DummyOperation()
{
	volatile int x = 0;
	for (int i = 0; i < 10000; i++)
	{
		x += i;
		//Ассемблеровская вставка cpuid
		unsigned int a = 0, b, c, d;
		asm volatile (
			"cpuid"
			: "=a"(a), "=b"(b), "=c"(c), "=d"(d)
			: "0"(0)
		);
	}
	return x;
}

//заглушка, которая гарантирует, что компилятор разместит ее сразу после функции DummyOperation
__attribute__((noinline)) void DummyOperationEnd() {}

unsigned __int64 GetDynamicThreshold()
{
	//фиксированный порог определенный на чистой системе
	return 15000000ULL;
	//Функция динамического определения порога
	/* cons tint calibrationRuns = 10;
	unsigned __int64 total = 0;
	for (int i = 0; i < calibrationRuns; ++i)
	{
		unsigned __int64 start = __rdtsc();
		DummyOperation();
		unsigned __int64 end = __rdtsc();
		total += (end - start);
	}
	unsigned __int64 avg = total / calibrationRuns;
	
	// запас 2x + 1000 тактов
	return avg * 3 + 5000; */
}

//Основная проверка, если среднее время превышает порог, то детект отладчик
bool IsTimingSuspicious(unsigned __int64 threshold, int iterations = 5)
{
	unsigned __int64 total = 0;
	for (int i = 0; i < iterations; ++i)
	{
		unsigned __int64 start = __rdtsc();
		DummyOperation(); //замеряемый код
		unsigned __int64 end = __rdtsc();
		total += (end - start);
	}

	unsigned __int64 avg = total / iterations;
	std::cout << "[TIMING] avg = " << avg << " ticks (threshold = " << threshold << ")" << std::endl;
	return (avg > threshold); //Если среднее значение больше порога - детект
}

int main()
{
	const char key = 'Z';
	//Зашифрованные строки
	std::vector<unsigned char> encAlert = {
	0x1E, 0x3F, 0x38, 0x2F, 0x3D, 0x3D, 0x3F, 0x28,
	0x7A, 0x3E, 0x3F, 0x2E, 0x3F, 0x39, 0x2E, 0x3F, 0x3E, 0x7B
	}; // “Debugger detected!”

	std::vector<unsigned char> encWelcome = {
	0x0D, 0x3F, 0x36, 0x39, 0x35, 0x37, 0x3F, 0x76,
	0x7A, 0x0F, 0x29, 0x3F, 0x28, 0x7B
	}; // “Welcome, User!”
	MessageBoxA(NULL, "CRC START", "MARKER", MB_OK); //Метка
	//Контроль целостности кода DummyOperation (CRC)
	{
		size_t funcSize = (uintptr_t)DummyOperationEnd - (uintptr_t)DummyOperation;
		unsigned int currentCRC = CalcChecksum((void*)DummyOperation, funcSize);
//Эталонное значение, полученное на чистой системе
		unsigned int expectedCRC = 0xf6c6aeda;

		std::cout << "[CRC] current: 0x" << std::hex << currentCRC << ", expected 0x" << expectedCRC << std::dec << std::endl;

		if (currentCRC != expectedCRC)
		{
			std::cout << "!!! " << decryptBytes(encAlert, key) << " (code modified)!!!" << std::endl;
			Sleep(2000);
			return(-1);
		}
	}
	
	//Динамический порог
	unsigned __int64 threshold = GetDynamicThreshold();
	
	//Классический IsDebuggerPresent
	if (IsDebuggerPresent())
	{
		std::cout << "!!! " << decryptBytes(encAlert, key) << " !!!" << std::endl;
		Sleep(2000);
		return -1;
	}

	//Тайминговая проверка
	if (IsTimingSuspicious(threshold))
	{
		std::cout << "!!! " << decryptBytes(encAlert, key) << " (timing) !!!" << std::endl;
		Sleep(2000);
		return -1;
	}
	MessageBoxA(NULL, "HWBP check!", "DEBUG", MB_OK); //Метка
	//Проверка брейкпоинта
	if (IsHardwareBreakpointSet())
	{
		std::cout << "!!! " << decryptBytes(encAlert, key) << " (hardware BP) !!!" << std::endl;
		Sleep(2000);
		return -1;
	}

	//Обычный код
	std::cout << decryptBytes(encWelcome, key) << std::endl;
	std::cout << "This data is protected." << std::endl;

	system("pause");
	return 0;
}
