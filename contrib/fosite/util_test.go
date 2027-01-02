package fosite

func must(e error) {
	if e != nil {
		panic(e)
	}
}
